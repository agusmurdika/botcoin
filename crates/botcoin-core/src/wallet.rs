use crate::address::Address;
use crate::error::{Error, Result};
use crate::params::{Network, DUST_LIMIT};
use crate::pq::{MlDsa65Keypair, SignatureAlgorithm, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};
use crate::tx::{OutPoint, Transaction, TxInput, TxOutput, TX_VERSION_LEGACY, TX_VERSION_PQ};
use crate::utxo::Coin;
use bip39::{Language, Mnemonic};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha512 = Hmac<Sha512>;

/// Distinct derivation domains so legacy Ed25519 mnemonics and PQ ML-DSA-65 mnemonics
/// NEVER silently produce equivalent key material or collide.
const HD_DOMAIN_ED25519_V1: &[u8] = b"BotCoin-HD-Ed25519-v1";
const HD_DOMAIN_MLDSA65_V2: &[u8] = b"BotCoin-HD-MLDSA65-v2";

/// Wallet format identifier for BotCoin PQ Wallet v2.
pub const WALLET_FORMAT_PQ_V2: &str = "BotCoin-PQ-Wallet-v2";
pub const WALLET_FILE_VERSION_LEGACY: u32 = 2;
pub const WALLET_FILE_VERSION_PQ_V2: u32 = 3;

const PBKDF2_ITERATIONS: u32 = 150_000;
/// Enforce KDF bounds when loading encrypted wallets to prevent KDF-downgrade and CPU-DoS attacks.
pub const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
pub const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;

/// On-disk wallet format supporting:
/// - **BotCoin PQ Wallet v2** (`version: 3`, `wallet_format: "BotCoin-PQ-Wallet-v2"`, `algorithm: "ml-dsa-65"`)
/// - **Legacy Ed25519 Wallet** (`version: 2`, `algorithm: "ed25519"`, preserved for loading & UTXO migration)
///
/// Both support PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 authenticated encryption with fresh random
/// salt and nonce per save. Private keys stay strictly local and are never transmitted to any node.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WalletFile {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_format: Option<String>,
    pub network: Network,
    /// Signature algorithm (`ml-dsa-65` for PQ Wallet v2; defaults to `ed25519` for legacy v2 files).
    #[serde(default)]
    pub algorithm: SignatureAlgorithm,
    pub encrypted: bool,
    /// Hex-encoded 32-byte master seed when `encrypted == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_hex: Option<String>,
    /// Encryption metadata when `encrypted == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_salt_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_iterations: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext_hex: Option<String>,
    /// Cached primary address (index 0) for convenience inspection without decrypting.
    pub primary_address: String,
}

/// Local deterministic BotCoin wallet supporting **BotCoin PQ Wallet v2 (NIST FIPS 204 ML-DSA-65)**
/// as default, while preserving legacy Ed25519 wallet loading and safe UTXO migration.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Wallet {
    #[zeroize(skip)]
    network: Network,
    #[zeroize(skip)]
    algorithm: SignatureAlgorithm,
    seed: [u8; 32],
}

impl Wallet {
    /// Generate a brand new **Post-Quantum ML-DSA-65 (BotCoin PQ Wallet v2)** using OS CSPRNG (`OsRng`).
    /// Returns `(Wallet, recovery_phrase_24_words)`.
    pub fn generate(network: Network) -> (Self, String) {
        Self::generate_with_algorithm(network, SignatureAlgorithm::MlDsa65)
    }

    /// Generate a legacy Ed25519 wallet (quantum-vulnerable; kept only for compatibility & migration tests).
    pub fn generate_legacy_ed25519(network: Network) -> (Self, String) {
        Self::generate_with_algorithm(network, SignatureAlgorithm::Ed25519)
    }

    /// Generate a wallet for an explicit `SignatureAlgorithm` using OS CSPRNG (`OsRng`).
    pub fn generate_with_algorithm(
        network: Network,
        algorithm: SignatureAlgorithm,
    ) -> (Self, String) {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &seed)
            .expect("32-byte entropy always produces valid 24-word mnemonic");
        let phrase = mnemonic.to_string();
        (
            Self {
                network,
                algorithm,
                seed,
            },
            phrase,
        )
    }

    /// Recover a **Post-Quantum ML-DSA-65 (BotCoin PQ Wallet v2)** deterministically from its
    /// 24-word recovery phrase.
    ///
    /// IMPORTANT: Legacy Ed25519 mnemonics use a different derivation domain and are NOT
    /// automatically compatible with ML-DSA-65. Use `from_mnemonic_legacy_ed25519` to recover
    /// an existing legacy Ed25519 wallet before migrating its UTXOs.
    pub fn from_mnemonic(network: Network, phrase: &str) -> Result<Self> {
        Self::from_mnemonic_with_algorithm(network, phrase, SignatureAlgorithm::MlDsa65)
    }

    /// Explicitly recover a legacy Ed25519 wallet from a legacy 24-word recovery phrase.
    pub fn from_mnemonic_legacy_ed25519(network: Network, phrase: &str) -> Result<Self> {
        Self::from_mnemonic_with_algorithm(network, phrase, SignatureAlgorithm::Ed25519)
    }

    pub fn from_mnemonic_with_algorithm(
        network: Network,
        phrase: &str,
        algorithm: SignatureAlgorithm,
    ) -> Result<Self> {
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase.trim())
            .map_err(|e| Error::Wallet(format!("invalid recovery phrase: {e}")))?;
        let entropy = mnemonic.to_entropy();
        let seed: [u8; 32] = entropy
            .try_into()
            .map_err(|_| Error::Wallet("expected 24-word (256-bit) recovery phrase".into()))?;
        Ok(Self {
            network,
            algorithm,
            seed,
        })
    }

    /// Export the 24-word recovery phrase for offline backup.
    pub fn recovery_phrase(&self) -> String {
        Mnemonic::from_entropy_in(Language::English, &self.seed)
            .expect("32-byte seed always encodes to 24-word mnemonic")
            .to_string()
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    pub fn is_quantum_resistant(&self) -> bool {
        self.algorithm.is_quantum_resistant()
    }

    /// Deterministically derive a 32-byte domain-separated child seed via HMAC-SHA512.
    fn derive_child_seed(&self, domain: &[u8], index: u32) -> [u8; 32] {
        let mut mac =
            <HmacSha512 as Mac>::new_from_slice(&self.seed).expect("HMAC accepts any key size");
        mac.update(domain);
        mac.update(&self.network.magic());
        mac.update(&index.to_le_bytes());
        let out = mac.finalize().into_bytes();
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&out[..32]);
        key_bytes
    }

    /// Deterministically derive the legacy Ed25519 `SigningKey` for `index`.
    pub fn derive_signing_key(&self, index: u32) -> SigningKey {
        let mut key_bytes = self.derive_child_seed(HD_DOMAIN_ED25519_V1, index);
        let sk = SigningKey::from_bytes(&key_bytes);
        key_bytes.zeroize();
        sk
    }

    /// Deterministically derive a NIST FIPS 204 `MlDsa65Keypair` for `index` using domain
    /// `"BotCoin-HD-MLDSA65-v2" || network.magic() || index`.
    pub fn derive_mldsa65_keypair(&self, index: u32) -> MlDsa65Keypair {
        let mut key_seed = self.derive_child_seed(HD_DOMAIN_MLDSA65_V2, index);
        let kp = MlDsa65Keypair::from_seed(key_seed);
        key_seed.zeroize();
        kp
    }

    /// Return the primary BotCoin Bech32m address (index 0):
    /// - PQ Wallet v2 -> Bech32m v2 ML-DSA-65 address (256-bit commitment)
    /// - Legacy Wallet -> Bech32m v1 Ed25519 address (160-bit hash)
    pub fn address(&self) -> Address {
        self.address_at(0)
    }

    /// Return the derived BotCoin Bech32m address at `index`.
    pub fn address_at(&self, index: u32) -> Address {
        match self.algorithm {
            SignatureAlgorithm::Ed25519 => {
                let sk = self.derive_signing_key(index);
                Address::from_pubkey(self.network, &sk.verifying_key().to_bytes())
            }
            SignatureAlgorithm::MlDsa65 => {
                let kp = self.derive_mldsa65_keypair(index);
                let pk = kp.verifying_key_bytes();
                Address::from_mldsa65_pubkey(self.network, &pk)
                    .expect("ML-DSA-65 verifying key always has valid length")
            }
        }
    }

    /// Save wallet to disk atomically (with Unix `0600` permissions).
    /// If `passphrase` is `Some`, encrypts the 256-bit master seed with PBKDF2-HMAC-SHA256
    /// (150,000 iterations, fresh random 16-byte salt) + ChaCha20-Poly1305 AEAD (fresh random 12-byte nonce).
    pub fn save(&self, path: impl AsRef<Path>, passphrase: Option<&str>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let primary_address = self.address().encode();
        let (version, wallet_format) = match self.algorithm {
            SignatureAlgorithm::MlDsa65 => (
                WALLET_FILE_VERSION_PQ_V2,
                Some(WALLET_FORMAT_PQ_V2.to_string()),
            ),
            SignatureAlgorithm::Ed25519 => (WALLET_FILE_VERSION_LEGACY, None),
        };

        let wf = if let Some(pass) = passphrase {
            let mut salt = [0u8; 16];
            let mut nonce_bytes = [0u8; 12];
            OsRng.fill_bytes(&mut salt);
            OsRng.fill_bytes(&mut nonce_bytes);

            let mut enc_key = [0u8; 32];
            pbkdf2_hmac::<Sha256>(pass.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut enc_key);
            let cipher = ChaCha20Poly1305::new_from_slice(&enc_key)
                .map_err(|_| Error::Wallet("cipher init failed".into()))?;
            enc_key.zeroize();

            let ciphertext = cipher
                .encrypt(Nonce::from_slice(&nonce_bytes), self.seed.as_slice())
                .map_err(|_| Error::Wallet("wallet encryption failed".into()))?;

            WalletFile {
                version,
                wallet_format,
                network: self.network,
                algorithm: self.algorithm,
                encrypted: true,
                seed_hex: None,
                kdf_salt_hex: Some(hex::encode(salt)),
                kdf_iterations: Some(PBKDF2_ITERATIONS),
                nonce_hex: Some(hex::encode(nonce_bytes)),
                ciphertext_hex: Some(hex::encode(ciphertext)),
                primary_address,
            }
        } else {
            WalletFile {
                version,
                wallet_format,
                network: self.network,
                algorithm: self.algorithm,
                encrypted: false,
                seed_hex: Some(hex::encode(self.seed)),
                kdf_salt_hex: None,
                kdf_iterations: None,
                nonce_hex: None,
                ciphertext_hex: None,
                primary_address,
            }
        };

        let mut bytes = serde_json::to_vec_pretty(&wf)?;
        let tmp_path = path.with_file_name(format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("botcoin-wallet"),
            std::process::id()
        ));

        let write_res = (|| -> Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        bytes.zeroize();
        write_res?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Parse, validate, and optionally decrypt a serialized `WalletFile` JSON byte slice.
    /// Enforces KDF iteration bounds, version/algorithm consistency, and `primary_address` integrity.
    pub fn from_json_bytes(raw: &[u8], passphrase: Option<&str>) -> Result<Self> {
        let wf: WalletFile = serde_json::from_slice(raw)?;
        if wf.version != WALLET_FILE_VERSION_LEGACY && wf.version != WALLET_FILE_VERSION_PQ_V2 {
            return Err(Error::Wallet(format!(
                "unsupported wallet file version {}",
                wf.version
            )));
        }
        if wf.version == WALLET_FILE_VERSION_PQ_V2 && wf.algorithm != SignatureAlgorithm::MlDsa65 {
            return Err(Error::Wallet(
                "PQ Wallet v2 (version 3) must use ml-dsa-65 algorithm".into(),
            ));
        }
        if wf.version == WALLET_FILE_VERSION_LEGACY && wf.algorithm != SignatureAlgorithm::Ed25519 {
            return Err(Error::Wallet(
                "legacy wallet (version 2) must use ed25519 algorithm".into(),
            ));
        }
        let seed: [u8; 32] = if wf.encrypted {
            let pass = passphrase
                .ok_or_else(|| Error::Wallet("wallet is encrypted; provide --passphrase".into()))?;
            let salt = hex::decode(
                wf.kdf_salt_hex
                    .as_deref()
                    .ok_or_else(|| Error::Wallet("missing kdf_salt_hex".into()))?,
            )
            .map_err(|_| Error::Wallet("invalid kdf_salt_hex".into()))?;
            if salt.len() < 16 || salt.len() > 64 {
                return Err(Error::Wallet("invalid kdf salt length".into()));
            }
            let iterations = wf
                .kdf_iterations
                .ok_or_else(|| Error::Wallet("missing kdf_iterations".into()))?;
            if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
                return Err(Error::Wallet(format!(
                    "kdf_iterations {} out of safe bounds ({}..={})",
                    iterations, MIN_PBKDF2_ITERATIONS, MAX_PBKDF2_ITERATIONS
                )));
            }
            let nonce_bytes = hex::decode(
                wf.nonce_hex
                    .as_deref()
                    .ok_or_else(|| Error::Wallet("missing nonce_hex".into()))?,
            )
            .map_err(|_| Error::Wallet("invalid nonce_hex".into()))?;
            if nonce_bytes.len() != 12 {
                return Err(Error::Wallet("invalid nonce length".into()));
            }
            let ciphertext = hex::decode(
                wf.ciphertext_hex
                    .as_deref()
                    .ok_or_else(|| Error::Wallet("missing ciphertext_hex".into()))?,
            )
            .map_err(|_| Error::Wallet("invalid ciphertext_hex".into()))?;
            if ciphertext.len() != 32 + 16 {
                return Err(Error::Wallet(
                    "invalid encrypted seed ciphertext length".into(),
                ));
            }

            let mut enc_key = [0u8; 32];
            pbkdf2_hmac::<Sha256>(pass.as_bytes(), &salt, iterations, &mut enc_key);
            let cipher = ChaCha20Poly1305::new_from_slice(&enc_key)
                .map_err(|_| Error::Wallet("cipher init failed".into()))?;
            enc_key.zeroize();

            let mut plaintext = cipher
                .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
                .map_err(|_| {
                    Error::Wallet("decryption failed (wrong passphrase or corrupted file)".into())
                })?;
            let arr: [u8; 32] = plaintext
                .as_slice()
                .try_into()
                .map_err(|_| Error::Wallet("invalid decrypted seed length".into()))?;
            plaintext.zeroize();
            arr
        } else {
            let seed_hex = wf
                .seed_hex
                .as_deref()
                .ok_or_else(|| Error::Wallet("missing seed_hex in unencrypted wallet".into()))?;
            if seed_hex.len() != 64 {
                return Err(Error::Wallet("invalid seed_hex length".into()));
            }
            let mut bytes =
                hex::decode(seed_hex).map_err(|_| Error::Wallet("invalid seed_hex".into()))?;
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::Wallet("invalid seed length".into()))?;
            bytes.zeroize();
            arr
        };
        let wallet = Self {
            network: wf.network,
            algorithm: wf.algorithm,
            seed,
        };
        if wallet.address().encode() != wf.primary_address {
            return Err(Error::Wallet(
                "wallet metadata integrity check failed: primary_address mismatch".into(),
            ));
        }
        Ok(wallet)
    }

    /// Load either a **BotCoin PQ Wallet v2** or a **legacy Ed25519 wallet** from disk.
    /// Requires `passphrase` if the wallet file is encrypted.
    pub fn load(path: impl AsRef<Path>, passphrase: Option<&str>) -> Result<Self> {
        let mut raw = fs::read(path)?;
        let res = Self::from_json_bytes(&raw, passphrase);
        raw.zeroize();
        res
    }

    /// Build and sign a UTXO transaction strictly locally.
    /// - Automatically produces a **v2 PQ transaction** when spending ML-DSA-65 UTXOs or sending to
    ///   a PQ v2 address, and preserves v1 compatibility for pure legacy-to-legacy spends.
    /// - Accounts accurately for ML-DSA-65 witness size (`1,952 + 3,309 = 5,261` raw bytes/input)
    ///   in fee calculation.
    #[allow(clippy::too_many_arguments)]
    pub fn build_and_sign_tx(
        &self,
        available_utxos: &[(OutPoint, Coin)],
        recipient: &str,
        amount: u64,
        fee_per_byte: u64,
        from_index: u32,
        next_height: u64,
        coinbase_maturity: u64,
    ) -> Result<(Transaction, u64)> {
        if amount == 0 {
            return Err(Error::InvalidTransaction("send amount must be > 0".into()));
        }
        let recipient_addr = Address::decode_for_network(recipient, self.network)?;
        let my_addr = self.address_at(from_index);
        let my_addr_str = my_addr.encode();

        let tx_version = if self.algorithm == SignatureAlgorithm::MlDsa65
            || recipient_addr.is_quantum_resistant()
        {
            TX_VERSION_PQ
        } else {
            TX_VERSION_LEGACY
        };

        let mut spendable: Vec<(OutPoint, Coin)> = available_utxos
            .iter()
            .filter(|(_, coin)| {
                coin.output.address == my_addr_str
                    && (!coin.coinbase
                        || next_height >= coin.height.saturating_add(coinbase_maturity))
            })
            .cloned()
            .collect();
        spendable.sort_by_key(|a| std::cmp::Reverse(a.1.output.value));

        let per_input_est = match self.algorithm {
            SignatureAlgorithm::MlDsa65 => 64 + ML_DSA_65_PK_LEN + ML_DSA_65_SIG_LEN,
            SignatureAlgorithm::Ed25519 => 260,
        };

        let mut chosen: Vec<(OutPoint, Coin)> = Vec::new();
        let mut selected_sum = 0u64;
        let fee_rate = fee_per_byte.max(1);
        let mut final_fee = 0u64;

        for (op, coin) in spendable {
            selected_sum = selected_sum
                .checked_add(coin.output.value)
                .ok_or(Error::Overflow)?;
            chosen.push((op, coin));

            let est_size = 64 + chosen.len() * per_input_est + 2 * 96;
            let est_fee = (est_size as u64).saturating_mul(fee_rate).max(250);
            if selected_sum >= amount.saturating_add(est_fee) {
                final_fee = est_fee;
                break;
            }
        }

        let needed = amount.saturating_add(final_fee.max(250));
        if chosen.is_empty() || selected_sum < needed {
            return Err(Error::InsufficientFunds {
                needed,
                available: selected_sum,
            });
        }

        let mut outputs = vec![TxOutput {
            value: amount,
            address: recipient_addr.encode(),
        }];
        let change = selected_sum - amount - final_fee;
        if change >= DUST_LIMIT {
            outputs.push(TxOutput {
                value: change,
                address: my_addr_str,
            });
        } else {
            final_fee = final_fee.saturating_add(change);
        }

        let inputs: Vec<TxInput> = chosen
            .iter()
            .map(|(op, _)| TxInput {
                previous: op.clone(),
                sig_alg: self.algorithm,
                public_key: String::new(),
                signature: String::new(),
                sequence: u32::MAX,
            })
            .collect();

        let mut tx = Transaction {
            version: tx_version,
            inputs,
            outputs,
            locktime: 0,
            coinbase_height: None,
            coinbase_data: Vec::new(),
        };

        match self.algorithm {
            SignatureAlgorithm::Ed25519 => {
                let sk = self.derive_signing_key(from_index);
                for (idx, (_, coin)) in chosen.iter().enumerate() {
                    tx.sign_input(idx, &sk, self.network, &coin.output)?;
                }
            }
            SignatureAlgorithm::MlDsa65 => {
                let kp = self.derive_mldsa65_keypair(from_index);
                for (idx, (_, coin)) in chosen.iter().enumerate() {
                    tx.sign_input_mldsa65(idx, &kp, self.network, &coin.output)?;
                }
            }
        }

        let actual_min_fee = (tx.serialized_size() as u64).saturating_mul(fee_rate);
        if final_fee < actual_min_fee {
            return Err(Error::InsufficientFunds {
                needed: amount.saturating_add(actual_min_fee),
                available: selected_sum,
            });
        }

        Ok((tx, final_fee))
    }

    /// Sweep all mature UTXOs from a **legacy Ed25519 wallet** into a **Post-Quantum ML-DSA-65
    /// v2 address** using a version 2 transaction signed strictly locally.
    pub fn build_utxo_migration_tx(
        &self,
        available_utxos: &[(OutPoint, Coin)],
        pq_destination: &str,
        fee_per_byte: u64,
        from_index: u32,
        next_height: u64,
        coinbase_maturity: u64,
    ) -> Result<(Transaction, u64, u64)> {
        if self.algorithm != SignatureAlgorithm::Ed25519 {
            return Err(Error::Wallet(
                "UTXO migration source must be a legacy Ed25519 wallet".into(),
            ));
        }
        let dest_addr = Address::decode_for_network(pq_destination, self.network)?;
        if !dest_addr.is_quantum_resistant() {
            return Err(Error::InvalidAddress(
                "migration destination must be a Post-Quantum v2 ML-DSA-65 address".into(),
            ));
        }
        let my_addr_str = self.address_at(from_index).encode();
        let spendable: Vec<(OutPoint, Coin)> = available_utxos
            .iter()
            .filter(|(_, coin)| {
                coin.output.address == my_addr_str
                    && (!coin.coinbase
                        || next_height >= coin.height.saturating_add(coinbase_maturity))
            })
            .cloned()
            .collect();
        if spendable.is_empty() {
            return Err(Error::InsufficientFunds {
                needed: DUST_LIMIT,
                available: 0,
            });
        }

        let total_in: u64 = spendable.iter().try_fold(0u64, |acc, (_, c)| {
            acc.checked_add(c.output.value).ok_or(Error::Overflow)
        })?;
        let fee_rate = fee_per_byte.max(1);
        let est_size = 64 + spendable.len() * 200 + 96;
        let fee = (est_size as u64).saturating_mul(fee_rate).max(250);
        if total_in <= fee || total_in - fee < DUST_LIMIT {
            return Err(Error::InsufficientFunds {
                needed: fee.saturating_add(DUST_LIMIT),
                available: total_in,
            });
        }
        let migrated_amount = total_in - fee;

        let inputs: Vec<TxInput> = spendable
            .iter()
            .map(|(op, _)| TxInput {
                previous: op.clone(),
                sig_alg: SignatureAlgorithm::Ed25519,
                public_key: String::new(),
                signature: String::new(),
                sequence: u32::MAX,
            })
            .collect();

        let mut tx = Transaction {
            version: TX_VERSION_PQ,
            inputs,
            outputs: vec![TxOutput {
                value: migrated_amount,
                address: dest_addr.encode(),
            }],
            locktime: 0,
            coinbase_height: None,
            coinbase_data: Vec::new(),
        };

        let sk = self.derive_signing_key(from_index);
        for (idx, (_, coin)) in spendable.iter().enumerate() {
            tx.sign_input(idx, &sk, self.network, &coin.output)?;
        }

        let min_fee = (tx.serialized_size() as u64).saturating_mul(fee_rate);
        if fee < min_fee {
            return Err(Error::InsufficientFunds {
                needed: migrated_amount.saturating_add(min_fee),
                available: total_in,
            });
        }
        Ok((tx, migrated_amount, fee))
    }
}
