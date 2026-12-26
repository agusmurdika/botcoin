use crate::address::{pq_pubkey_commitment, pubkey_to_hash, Address};
use crate::error::{Error, Result};
use crate::params::{ConsensusParams, Network};
use crate::pq::{
    ml_dsa_65_verify, tx_signing_context, MlDsa65Keypair, SignatureAlgorithm, ML_DSA_65_PK_LEN,
    ML_DSA_65_SIG_LEN,
};
use crate::uint256::{sha256d, Hash256};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Legacy v1 transaction format (Ed25519 only; preserved bit-for-bit for historical blocks & genesis).
pub const TX_VERSION_LEGACY: u32 = 1;
/// Post-Quantum v2 transaction format (supports NIST FIPS 204 ML-DSA-65 + legacy Ed25519 UTXO migration).
pub const TX_VERSION_PQ: u32 = 2;

const SIGHASH_V1_DOMAIN: &[u8] = b"BotCoin-SigHash-v1";
const SIGHASH_V2_DOMAIN: &[u8] = b"BotCoin-SigHash-v2";
const TXID_DOMAIN: &[u8] = b"BotCoin-TxId-v1";
const WTXID_DOMAIN: &[u8] = b"BotCoin-WTxId-v1";

/// Maximum inputs or outputs per transaction (DoS protection).
pub const MAX_TX_INPUTS: usize = 2_000;
pub const MAX_TX_OUTPUTS: usize = 2_000;

/// Maximum coinbase payload size in bytes (matching Bitcoin's 100-byte coinbase scriptSig cap).
pub const MAX_COINBASE_DATA_LEN: usize = 100;

/// Locktime threshold separating block height (< 500_000_000) from Unix timestamp (>= 500_000_000),
/// matching Bitcoin Core's `LOCKTIME_THRESHOLD`.
pub const LOCKTIME_THRESHOLD: u64 = 500_000_000;

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Unique reference to a previous transaction output.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    pub txid: Hash256,
    pub vout: u32,
}

impl OutPoint {
    pub const COINBASE: Self = Self {
        txid: Hash256::ZERO,
        vout: u32::MAX,
    };

    pub fn is_null(&self) -> bool {
        self.txid.is_zero() && self.vout == u32::MAX
    }
}

/// Transaction input referencing a previous UTXO and carrying cryptographic authorization witness
/// (either legacy Ed25519 or post-quantum NIST FIPS 204 ML-DSA-65).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxInput {
    pub previous: OutPoint,
    /// Signature algorithm for this input (`ed25519` for v1/legacy, `ml-dsa-65` for PQ v2).
    #[serde(default)]
    pub sig_alg: SignatureAlgorithm,
    /// Lowercase hex-encoded public key (32 bytes for Ed25519, 1,952 bytes for ML-DSA-65, empty for coinbase).
    pub public_key: String,
    /// Lowercase hex-encoded signature (64 bytes for Ed25519, 3,309 bytes for ML-DSA-65, empty for coinbase).
    pub signature: String,
    /// Sequence number (0xffff_ffff = final).
    #[serde(default = "default_sequence")]
    pub sequence: u32,
}

fn default_sequence() -> u32 {
    u32::MAX
}

/// Transaction output paying `value` base units to a validated BotCoin Bech32m `address`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxOutput {
    pub value: u64,
    pub address: String,
}

/// BotCoin UTXO transaction (version 1 = legacy Ed25519, version 2 = PQ ML-DSA-65 / migration).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    /// Block height (< 500_000_000) or Unix timestamp (>= 500_000_000) before which tx is non-final.
    pub locktime: u64,
    /// Coinbase-only BIP-34 style block height commitment + extra message/nonce bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coinbase_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coinbase_data: Vec<u8>,
}

impl Transaction {
    /// Construct a coinbase transaction committing to `height` (BIP-34 uniqueness) and optional payload.
    /// Note: Genesis (height 0) remains version 1 for strict Genesis hash preservation; coinbases
    /// paying PQ v2 addresses automatically use version 2 (`TX_VERSION_PQ`).
    pub fn coinbase(height: u64, reward: u64, to_address: &Address, mut data: Vec<u8>) -> Self {
        data.truncate(MAX_COINBASE_DATA_LEN);
        let version = if to_address.is_quantum_resistant() {
            TX_VERSION_PQ
        } else {
            TX_VERSION_LEGACY
        };
        Self {
            version,
            inputs: vec![TxInput {
                previous: OutPoint::COINBASE,
                sig_alg: SignatureAlgorithm::Ed25519,
                public_key: String::new(),
                signature: String::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value: reward,
                address: to_address.encode(),
            }],
            locktime: 0,
            coinbase_height: Some(height),
            coinbase_data: data,
        }
    }

    pub fn is_coinbase(&self) -> bool {
        self.inputs.len() == 1
            && self.inputs[0].previous.is_null()
            && self.coinbase_height.is_some()
    }

    /// Number of Post-Quantum (ML-DSA-65) signature verifications required by this transaction.
    pub fn pq_sigops(&self) -> usize {
        if self.is_coinbase() {
            return 0;
        }
        self.inputs
            .iter()
            .filter(|inp| inp.sig_alg == SignatureAlgorithm::MlDsa65)
            .count()
    }

    /// Canonical non-witness serialization used for `txid` (SegWit-style malleability resistance).
    /// - Version 1 layout is frozen bit-for-bit to preserve Genesis & historical txids.
    /// - Version 2 additionally commits to each input's `sig_alg` identifier.
    pub fn serialize_base(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for inp in &self.inputs {
            buf.extend_from_slice(inp.previous.txid.as_bytes());
            buf.extend_from_slice(&inp.previous.vout.to_le_bytes());
            buf.extend_from_slice(&inp.sequence.to_le_bytes());
            if self.version >= TX_VERSION_PQ {
                buf.push(inp.sig_alg.as_u8());
            }
        }
        buf.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            buf.extend_from_slice(&out.value.to_le_bytes());
            let addr_bytes = out.address.as_bytes();
            buf.extend_from_slice(&(addr_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(addr_bytes);
        }
        buf.extend_from_slice(&self.locktime.to_le_bytes());
        match self.coinbase_height {
            Some(h) => {
                buf.push(1);
                buf.extend_from_slice(&h.to_le_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&(self.coinbase_data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.coinbase_data);
        buf
    }

    /// Full canonical serialization including public keys and signatures (used for `wtxid` and size).
    /// - Version 1 keeps historical ASCII hex length encoding for strict compatibility.
    /// - Version 2 encodes decoded raw witness bytes (1,952-byte ML-DSA-65 pk + 3,309-byte sig)
    ///   so size & fee accounting reflect true cryptographic byte weight instead of 2x hex overhead.
    pub fn serialize_full(&self) -> Vec<u8> {
        let mut buf = self.serialize_base();
        if self.version == TX_VERSION_LEGACY {
            for inp in &self.inputs {
                let pk = inp.public_key.as_bytes();
                let sig = inp.signature.as_bytes();
                buf.extend_from_slice(&(pk.len() as u32).to_le_bytes());
                buf.extend_from_slice(pk);
                buf.extend_from_slice(&(sig.len() as u32).to_le_bytes());
                buf.extend_from_slice(sig);
            }
        } else {
            for inp in &self.inputs {
                buf.push(inp.sig_alg.as_u8());
                let pk_raw = hex::decode(&inp.public_key)
                    .unwrap_or_else(|_| inp.public_key.as_bytes().to_vec());
                let sig_raw = hex::decode(&inp.signature)
                    .unwrap_or_else(|_| inp.signature.as_bytes().to_vec());
                buf.extend_from_slice(&(pk_raw.len() as u32).to_le_bytes());
                buf.extend_from_slice(&pk_raw);
                buf.extend_from_slice(&(sig_raw.len() as u32).to_le_bytes());
                buf.extend_from_slice(&sig_raw);
            }
        }
        buf
    }

    pub fn serialized_size(&self) -> usize {
        self.serialize_full().len()
    }

    /// Malleability-resistant transaction ID (`SHA256d("BotCoin-TxId-v1" || base_bytes)`).
    pub fn txid(&self) -> Hash256 {
        let base = self.serialize_base();
        let mut preimage = Vec::with_capacity(TXID_DOMAIN.len() + base.len());
        preimage.extend_from_slice(TXID_DOMAIN);
        preimage.extend_from_slice(&base);
        Hash256::sha256d(&preimage)
    }

    /// Witness-inclusive transaction hash (`SHA256d("BotCoin-WTxId-v1" || full_bytes)`).
    pub fn wtxid(&self) -> Hash256 {
        let full = self.serialize_full();
        let mut preimage = Vec::with_capacity(WTXID_DOMAIN.len() + full.len());
        preimage.extend_from_slice(WTXID_DOMAIN);
        preimage.extend_from_slice(&full);
        Hash256::sha256d(&preimage)
    }

    /// Domain-separated sighash committing to network magic, versioned domain, algorithm ID (v2),
    /// all inputs/outputs/locktime, the specific `input_index`, and the spent output's value/address.
    pub fn sighash(
        &self,
        network: Network,
        input_index: usize,
        spent_output: &TxOutput,
    ) -> [u8; 32] {
        let base = self.serialize_base();
        let domain = if self.version >= TX_VERSION_PQ {
            SIGHASH_V2_DOMAIN
        } else {
            SIGHASH_V1_DOMAIN
        };
        let mut preimage = Vec::with_capacity(
            domain.len() + 4 + 1 + base.len() + 4 + 8 + 4 + spent_output.address.len(),
        );
        preimage.extend_from_slice(domain);
        preimage.extend_from_slice(&network.magic());
        if self.version >= TX_VERSION_PQ {
            let alg_byte = self
                .inputs
                .get(input_index)
                .map(|i| i.sig_alg.as_u8())
                .unwrap_or(0);
            preimage.push(alg_byte);
        }
        preimage.extend_from_slice(&base);
        preimage.extend_from_slice(&(input_index as u32).to_le_bytes());
        preimage.extend_from_slice(&spent_output.value.to_le_bytes());
        preimage.extend_from_slice(&(spent_output.address.len() as u32).to_le_bytes());
        preimage.extend_from_slice(spent_output.address.as_bytes());
        sha256d(&preimage)
    }

    /// Sign a single input locally using a legacy Ed25519 `SigningKey` (used for v1 historical txs
    /// and v2 legacy-to-PQ UTXO migration transactions).
    pub fn sign_input(
        &mut self,
        index: usize,
        key: &SigningKey,
        network: Network,
        spent_output: &TxOutput,
    ) -> Result<()> {
        if index >= self.inputs.len() {
            return Err(Error::InvalidTransaction(
                "input index out of bounds".into(),
            ));
        }
        self.inputs[index].sig_alg = SignatureAlgorithm::Ed25519;
        let msg = self.sighash(network, index, spent_output);
        let sig = key.sign(&msg);
        self.inputs[index].public_key = hex::encode(key.verifying_key().to_bytes());
        self.inputs[index].signature = hex::encode(sig.to_bytes());
        Ok(())
    }

    /// Sign a single input locally using a Post-Quantum NIST FIPS 204 `MlDsa65Keypair` (v2 only).
    pub fn sign_input_mldsa65(
        &mut self,
        index: usize,
        keypair: &MlDsa65Keypair,
        network: Network,
        spent_output: &TxOutput,
    ) -> Result<()> {
        if self.version < TX_VERSION_PQ {
            return Err(Error::InvalidTransaction(
                "ML-DSA-65 signatures require transaction version 2".into(),
            ));
        }
        if index >= self.inputs.len() {
            return Err(Error::InvalidTransaction(
                "input index out of bounds".into(),
            ));
        }
        self.inputs[index].sig_alg = SignatureAlgorithm::MlDsa65;
        let msg = self.sighash(network, index, spent_output);
        let ctx = tx_signing_context(network);
        let pk_bytes = keypair.verifying_key_bytes();
        let sig_bytes = keypair.sign_with_context(&msg, &ctx)?;
        self.inputs[index].public_key = hex::encode(pk_bytes);
        self.inputs[index].signature = hex::encode(sig_bytes);
        Ok(())
    }

    /// Strictly verify input `index` against the UTXO `spent_output` for `network`.
    /// Enforces exact match between the spent address's signature algorithm and `inp.sig_alg`.
    pub fn verify_input(
        &self,
        index: usize,
        network: Network,
        spent_output: &TxOutput,
    ) -> Result<()> {
        let inp = self
            .inputs
            .get(index)
            .ok_or_else(|| Error::InvalidTransaction("input index out of bounds".into()))?;
        let expected_addr = Address::decode_for_network(&spent_output.address, network)?;

        // Prevent cross-algorithm confusion: input signature algorithm MUST match address algorithm.
        if inp.sig_alg != expected_addr.algorithm {
            return Err(Error::Signature);
        }

        match expected_addr.algorithm {
            SignatureAlgorithm::Ed25519 => {
                let expected_hash = expected_addr.legacy_pubkey_hash().ok_or(Error::Signature)?;
                if inp.public_key.len() != 64
                    || inp.signature.len() != 128
                    || !is_lower_hex(&inp.public_key)
                    || !is_lower_hex(&inp.signature)
                {
                    return Err(Error::Signature);
                }
                let pk_bytes = hex::decode(&inp.public_key).map_err(|_| Error::Signature)?;
                let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| Error::Signature)?;
                if pubkey_to_hash(&pk_arr) != expected_hash {
                    return Err(Error::Signature);
                }
                let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| Error::Signature)?;
                let sig_bytes = hex::decode(&inp.signature).map_err(|_| Error::Signature)?;
                let sig = Signature::from_slice(&sig_bytes).map_err(|_| Error::Signature)?;
                let msg = self.sighash(network, index, spent_output);
                vk.verify_strict(&msg, &sig).map_err(|_| Error::Signature)?;
                Ok(())
            }
            SignatureAlgorithm::MlDsa65 => {
                if self.version < TX_VERSION_PQ {
                    return Err(Error::InvalidTransaction(
                        "ML-DSA-65 input not permitted in legacy v1 transaction".into(),
                    ));
                }
                let expected_commitment = expected_addr.pq_commitment().ok_or(Error::Signature)?;
                if inp.public_key.len() != ML_DSA_65_PK_LEN * 2
                    || inp.signature.len() != ML_DSA_65_SIG_LEN * 2
                    || !is_lower_hex(&inp.public_key)
                    || !is_lower_hex(&inp.signature)
                {
                    return Err(Error::Signature);
                }
                let pk_bytes = hex::decode(&inp.public_key).map_err(|_| Error::Signature)?;
                let actual_commitment =
                    pq_pubkey_commitment(network, SignatureAlgorithm::MlDsa65, &pk_bytes);
                if actual_commitment != expected_commitment {
                    return Err(Error::Signature);
                }
                let sig_bytes = hex::decode(&inp.signature).map_err(|_| Error::Signature)?;
                let msg = self.sighash(network, index, spent_output);
                let ctx = tx_signing_context(network);
                ml_dsa_65_verify(&pk_bytes, &msg, &ctx, &sig_bytes)
            }
        }
    }

    /// Check whether this transaction is final at `(block_height, median_time_past)`.
    pub fn is_final(&self, block_height: u64, median_time_past: u64) -> bool {
        if self.locktime == 0 {
            return true;
        }
        let threshold = if self.locktime < LOCKTIME_THRESHOLD {
            block_height
        } else {
            median_time_past
        };
        if self.locktime < threshold {
            return true;
        }
        self.inputs.iter().all(|i| i.sequence == u32::MAX)
    }

    /// Context-free consensus checks modeled on Bitcoin Core's `CheckTransaction`,
    /// extended for versioned PQ transactions (v1 & v2).
    pub fn validate_structure(&self, params: &ConsensusParams) -> Result<()> {
        if self.version != TX_VERSION_LEGACY && self.version != TX_VERSION_PQ {
            return Err(Error::InvalidTransaction(format!(
                "unsupported tx version {} (expected 1 or 2)",
                self.version
            )));
        }
        if self.inputs.is_empty() {
            return Err(Error::InvalidTransaction("tx has no inputs".into()));
        }
        if self.outputs.is_empty() {
            return Err(Error::InvalidTransaction("tx has no outputs".into()));
        }
        if self.inputs.len() > MAX_TX_INPUTS {
            return Err(Error::InvalidTransaction("too many inputs".into()));
        }
        if self.outputs.len() > MAX_TX_OUTPUTS {
            return Err(Error::InvalidTransaction("too many outputs".into()));
        }
        // Bound witness string lengths before serialize_full() to prevent oversized hex decode DoS.
        for inp in &self.inputs {
            if inp.public_key.len() > ML_DSA_65_PK_LEN * 2
                || inp.signature.len() > ML_DSA_65_SIG_LEN * 2
            {
                return Err(Error::InvalidTransaction(
                    "input witness field exceeds maximum algorithm length".into(),
                ));
            }
        }
        if self.serialized_size() > params.max_tx_size {
            return Err(Error::InvalidTransaction(format!(
                "tx exceeds max size ({} > {})",
                self.serialized_size(),
                params.max_tx_size
            )));
        }

        // Output value range & overflow check (CVE-2010-5139) + network address validation.
        let mut total_out = 0u64;
        for out in &self.outputs {
            if out.value == 0 {
                return Err(Error::InvalidTransaction(
                    "output value must be greater than zero".into(),
                ));
            }
            if out.value > params.max_supply {
                return Err(Error::InvalidTransaction(
                    "output value exceeds max supply".into(),
                ));
            }
            total_out = total_out.checked_add(out.value).ok_or(Error::Overflow)?;
            if total_out > params.max_supply {
                return Err(Error::InvalidTransaction(
                    "total output value exceeds max supply".into(),
                ));
            }
            let decoded_addr = Address::decode_for_network(&out.address, params.network)?;
            if decoded_addr.encode() != out.address {
                return Err(Error::InvalidTransaction(
                    "output address must use canonical lowercase Bech32m encoding".into(),
                ));
            }
            if self.version == TX_VERSION_LEGACY && decoded_addr.is_quantum_resistant() {
                return Err(Error::InvalidTransaction(
                    "PQ v2 address outputs require transaction version 2".into(),
                ));
            }
        }

        // Duplicate input check (CVE-2018-17144).
        let mut seen_inputs = BTreeSet::new();
        for inp in &self.inputs {
            if !seen_inputs.insert(&inp.previous) {
                return Err(Error::InvalidTransaction(
                    "duplicate input outpoint in transaction".into(),
                ));
            }
            if self.version == TX_VERSION_LEGACY && inp.sig_alg != SignatureAlgorithm::Ed25519 {
                return Err(Error::InvalidTransaction(
                    "legacy v1 transaction cannot use PQ signature algorithm".into(),
                ));
            }
        }

        if self.is_coinbase() {
            if self.coinbase_data.len() > MAX_COINBASE_DATA_LEN {
                return Err(Error::InvalidTransaction(
                    "coinbase data exceeds maximum length".into(),
                ));
            }
            if !self.inputs[0].public_key.is_empty() || !self.inputs[0].signature.is_empty() {
                return Err(Error::InvalidTransaction(
                    "coinbase input cannot contain public_key or signature witness".into(),
                ));
            }
        } else {
            if self.coinbase_height.is_some() || !self.coinbase_data.is_empty() {
                return Err(Error::InvalidTransaction(
                    "non-coinbase tx cannot set coinbase fields".into(),
                ));
            }
            for inp in &self.inputs {
                if inp.previous.is_null() {
                    return Err(Error::InvalidTransaction(
                        "non-coinbase tx has null prevout".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Contextual consensus activation check at `height`:
    /// - Rejects v2 transactions & PQ v2 addresses before `params.pq_activation_height`.
    /// - After `params.legacy_output_sunset_height`, rejects any NEW outputs to legacy Ed25519
    ///   addresses (blocking downgrade back to quantum-vulnerable addresses while still allowing
    ///   legacy UTXOs to be spent and migrated into PQ v2 addresses!).
    pub fn validate_activation_rules(&self, params: &ConsensusParams, height: u64) -> Result<()> {
        let pq_active = params.is_pq_active(height);
        let legacy_sunset = params.is_legacy_output_sunset(height);

        if !pq_active && self.version >= TX_VERSION_PQ {
            return Err(Error::InvalidTransaction(format!(
                "PQ transaction v{} not yet active at height {height} (activates at {})",
                self.version, params.pq_activation_height
            )));
        }

        for out in &self.outputs {
            let addr = Address::decode_for_network(&out.address, params.network)?;
            if !pq_active && addr.is_quantum_resistant() {
                return Err(Error::InvalidTransaction(format!(
                    "PQ v2 address not yet active at height {height} (activates at {})",
                    params.pq_activation_height
                )));
            }
            if legacy_sunset && addr.is_legacy() {
                return Err(Error::InvalidTransaction(format!(
                    "new outputs to quantum-vulnerable legacy Ed25519 addresses are disabled at height {height} (sunset at {:?}); use a PQ ML-DSA-65 address",
                    params.legacy_output_sunset_height
                )));
            }
        }

        Ok(())
    }

    pub fn total_output_value(&self) -> Result<u64> {
        self.outputs.iter().try_fold(0u64, |acc, o| {
            acc.checked_add(o.value).ok_or(Error::Overflow)
        })
    }
}
