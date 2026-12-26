use crate::error::{Error, Result};
use crate::params::Network;
use crate::pq::{SignatureAlgorithm, ML_DSA_65_PK_LEN};
use crate::uint256::sha256d;
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Legacy BotCoin address payload version byte (160-bit Ed25519 PubKeyHash — quantum-vulnerable).
pub const ADDRESS_VERSION_V1: u8 = 0x01;
/// Post-Quantum BotCoin address payload version byte (alg_id + 256-bit domain-separated commitment).
pub const ADDRESS_VERSION_V2: u8 = 0x02;

const ADDR_V1_HASH_DOMAIN: &[u8] = b"BotCoin-Addr-v1";
const ADDR_V2_HASH_DOMAIN: &[u8] = b"BotCoin-Addr-v2";

/// Legacy 20-byte Ed25519 public key hash (`SHA256d("BotCoin-Addr-v1" || ed25519_pubkey)[0..20]`).
pub type PubKeyHash = [u8; 20];

/// Post-Quantum 32-byte (256-bit) public key commitment.
pub type PqPubKeyCommitment = [u8; 32];

/// Compute the legacy 20-byte BotCoin v1 PubKeyHash from a 32-byte Ed25519 verifying key.
pub fn pubkey_to_hash(pubkey: &[u8; 32]) -> PubKeyHash {
    let mut preimage = Vec::with_capacity(ADDR_V1_HASH_DOMAIN.len() + 32);
    preimage.extend_from_slice(ADDR_V1_HASH_DOMAIN);
    preimage.extend_from_slice(pubkey);
    let digest = sha256d(&preimage);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

/// Compute the 256-bit (32-byte) domain-separated PQ public key commitment binding
/// network magic, signature algorithm identifier, and full public key bytes:
/// `SHA256d("BotCoin-Addr-v2" || network.magic() || [alg_id] || pubkey_bytes)`.
pub fn pq_pubkey_commitment(
    network: Network,
    algorithm: SignatureAlgorithm,
    pubkey_bytes: &[u8],
) -> PqPubKeyCommitment {
    let mut preimage = Vec::with_capacity(ADDR_V2_HASH_DOMAIN.len() + 4 + 1 + pubkey_bytes.len());
    preimage.extend_from_slice(ADDR_V2_HASH_DOMAIN);
    preimage.extend_from_slice(&network.magic());
    preimage.push(algorithm.as_u8());
    preimage.extend_from_slice(pubkey_bytes);
    sha256d(&preimage)
}

/// Cryptographic commitment payload inside a BotCoin address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AddressCommitment {
    /// Legacy v1: 160-bit Ed25519 PubKeyHash (not quantum-resistant).
    LegacyHash160(PubKeyHash),
    /// Post-quantum v2: full 256-bit domain-separated commitment.
    PqHash256(PqPubKeyCommitment),
}

/// Validated BotCoin Bech32m address supporting both:
/// - **v1 Legacy Ed25519**: 21-byte payload `[0x01 || hash160]` (quantum-vulnerable, preserved for historical blocks & UTXO migration).
/// - **v2 Post-Quantum ML-DSA-65**: 34-byte payload `[0x02 || alg_id=0x02 || hash256]` (256-bit commitment, network-bound).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Address {
    pub network: Network,
    pub version: u8,
    pub algorithm: SignatureAlgorithm,
    pub commitment: AddressCommitment,
}

impl Address {
    /// Construct a legacy v1 Ed25519 address (preserved for historical compatibility & migration).
    pub fn from_pubkey(network: Network, pubkey: &[u8; 32]) -> Self {
        Self {
            network,
            version: ADDRESS_VERSION_V1,
            algorithm: SignatureAlgorithm::Ed25519,
            commitment: AddressCommitment::LegacyHash160(pubkey_to_hash(pubkey)),
        }
    }

    /// Construct a legacy v1 address from a raw 20-byte hash (used by the frozen Genesis coinbase).
    pub fn from_pubkey_hash(network: Network, pubkey_hash: PubKeyHash) -> Self {
        Self {
            network,
            version: ADDRESS_VERSION_V1,
            algorithm: SignatureAlgorithm::Ed25519,
            commitment: AddressCommitment::LegacyHash160(pubkey_hash),
        }
    }

    /// Construct a Post-Quantum v2 address from a 1,952-byte FIPS 204 ML-DSA-65 public key.
    pub fn from_mldsa65_pubkey(network: Network, pubkey_bytes: &[u8]) -> Result<Self> {
        if pubkey_bytes.len() != ML_DSA_65_PK_LEN {
            return Err(Error::InvalidAddress(format!(
                "expected {ML_DSA_65_PK_LEN}-byte ML-DSA-65 public key, got {}",
                pubkey_bytes.len()
            )));
        }
        let commitment = pq_pubkey_commitment(network, SignatureAlgorithm::MlDsa65, pubkey_bytes);
        Ok(Self {
            network,
            version: ADDRESS_VERSION_V2,
            algorithm: SignatureAlgorithm::MlDsa65,
            commitment: AddressCommitment::PqHash256(commitment),
        })
    }

    /// Construct a Post-Quantum v2 address directly from an existing 256-bit commitment.
    pub fn from_pq_commitment(
        network: Network,
        algorithm: SignatureAlgorithm,
        commitment: PqPubKeyCommitment,
    ) -> Result<Self> {
        if !algorithm.is_quantum_resistant() {
            return Err(Error::InvalidAddress(
                "v2 PQ address requires a quantum-resistant signature algorithm".into(),
            ));
        }
        Ok(Self {
            network,
            version: ADDRESS_VERSION_V2,
            algorithm,
            commitment: AddressCommitment::PqHash256(commitment),
        })
    }

    /// Returns `true` if this address uses a post-quantum address version & signature algorithm.
    pub fn is_quantum_resistant(&self) -> bool {
        self.version >= ADDRESS_VERSION_V2 && self.algorithm.is_quantum_resistant()
    }

    /// Returns `true` if this is a legacy v1 Ed25519 address (quantum-vulnerable).
    pub fn is_legacy(&self) -> bool {
        !self.is_quantum_resistant()
    }

    pub fn legacy_pubkey_hash(&self) -> Option<PubKeyHash> {
        match self.commitment {
            AddressCommitment::LegacyHash160(h) => Some(h),
            AddressCommitment::PqHash256(_) => None,
        }
    }

    pub fn pq_commitment(&self) -> Option<PqPubKeyCommitment> {
        match self.commitment {
            AddressCommitment::PqHash256(h) => Some(h),
            AddressCommitment::LegacyHash160(_) => None,
        }
    }

    /// Encode this address as a Bech32m string with BotCoin's network-specific HRP.
    pub fn encode(&self) -> String {
        let hrp = Hrp::parse(self.network.address_hrp()).expect("valid static HRP");
        let payload = match self.commitment {
            AddressCommitment::LegacyHash160(hash160) => {
                let mut buf = Vec::with_capacity(21);
                buf.push(ADDRESS_VERSION_V1);
                buf.extend_from_slice(&hash160);
                buf
            }
            AddressCommitment::PqHash256(hash256) => {
                let mut buf = Vec::with_capacity(34);
                buf.push(ADDRESS_VERSION_V2);
                buf.push(self.algorithm.as_u8());
                buf.extend_from_slice(&hash256);
                buf
            }
        };
        bech32::encode::<Bech32m>(hrp, &payload).expect("valid bech32m encoding")
    }

    /// Decode and strictly validate a BotCoin Bech32m address (v1 legacy or v2 PQ).
    /// Rejects malformed checksums, non-Bech32m strings (including Bitcoin), wrong lengths,
    /// unknown version bytes, unknown algorithm IDs, and unknown network HRPs.
    pub fn decode(s: &str) -> Result<Self> {
        let checked = CheckedHrpstring::new::<Bech32m>(s)
            .map_err(|e| Error::InvalidAddress(format!("bech32m decode failed: {e}")))?;
        let hrp_str = checked.hrp().as_str().to_ascii_lowercase();
        let network = Network::from_hrp(&hrp_str).ok_or_else(|| {
            Error::InvalidAddress(format!(
                "unsupported address prefix '{hrp_str}' (not a BotCoin network)"
            ))
        })?;
        let payload: Vec<u8> = checked.byte_iter().collect();
        let version = *payload
            .first()
            .ok_or_else(|| Error::InvalidAddress("empty address payload".into()))?;

        match version {
            ADDRESS_VERSION_V1 => {
                if payload.len() != 21 {
                    return Err(Error::InvalidAddress(format!(
                        "v1 legacy address expects 21-byte payload, got {}",
                        payload.len()
                    )));
                }
                let mut hash160 = [0u8; 20];
                hash160.copy_from_slice(&payload[1..21]);
                Ok(Self {
                    network,
                    version: ADDRESS_VERSION_V1,
                    algorithm: SignatureAlgorithm::Ed25519,
                    commitment: AddressCommitment::LegacyHash160(hash160),
                })
            }
            ADDRESS_VERSION_V2 => {
                if payload.len() != 34 {
                    return Err(Error::InvalidAddress(format!(
                        "v2 PQ address expects 34-byte payload, got {}",
                        payload.len()
                    )));
                }
                let alg = SignatureAlgorithm::from_u8(payload[1]).ok_or_else(|| {
                    Error::InvalidAddress(format!("unknown signature algorithm id {}", payload[1]))
                })?;
                if !alg.is_quantum_resistant() {
                    return Err(Error::InvalidAddress(format!(
                        "v2 PQ address cannot use non-PQ algorithm '{alg}'"
                    )));
                }
                let mut hash256 = [0u8; 32];
                hash256.copy_from_slice(&payload[2..34]);
                Ok(Self {
                    network,
                    version: ADDRESS_VERSION_V2,
                    algorithm: alg,
                    commitment: AddressCommitment::PqHash256(hash256),
                })
            }
            other => Err(Error::InvalidAddress(format!(
                "unsupported address version {other}"
            ))),
        }
    }

    /// Decode and verify that the address belongs strictly to `expected_network`.
    pub fn decode_for_network(s: &str, expected_network: Network) -> Result<Self> {
        let addr = Self::decode(s)?;
        if addr.network != expected_network {
            return Err(Error::InvalidAddress(format!(
                "address belongs to {}, expected {}",
                addr.network, expected_network
            )));
        }
        Ok(addr)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}
