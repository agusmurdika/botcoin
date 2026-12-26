//! Post-Quantum Cryptography primitives standardized by NIST:
//! - NIST FIPS 204: ML-DSA-65 (`ml-dsa` RustCrypto crate) for digital signatures
//! - NIST FIPS 203: ML-KEM-768 (`ml-kem` RustCrypto crate) for key encapsulation
//!
//! All secret key material is zeroized on drop. No custom/homebrew PQ math is implemented here.

use crate::error::{Error, Result};
use crate::params::Network;
use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, Keypair, MlDsa65,
    Seed as MlDsaSeed, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport, KeyInit};
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{
    Ciphertext, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey, MlKem768,
    Seed as MlKemSeed, B32,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Exact FIPS 204 ML-DSA-65 byte sizes (NIST Security Category 3).
pub const ML_DSA_65_SEED_LEN: usize = 32;
pub const ML_DSA_65_PK_LEN: usize = 1_952;
pub const ML_DSA_65_SK_LEN: usize = 4_032;
pub const ML_DSA_65_SIG_LEN: usize = 3_309;

/// Exact FIPS 203 ML-KEM-768 byte sizes (NIST Security Category 3).
pub const ML_KEM_768_SEED_LEN: usize = 64;
pub const ML_KEM_768_EK_LEN: usize = 1_184;
pub const ML_KEM_768_DK_LEN: usize = 2_400;
pub const ML_KEM_768_CT_LEN: usize = 1_088;
pub const ML_KEM_768_SS_LEN: usize = 32;

const ML_DSA_TX_CTX_PREFIX: &[u8] = b"BotCoin-MLDSA65-Tx-v2";

/// Supported digital signature algorithms in BotCoin consensus and wallets.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    /// Legacy classical Ed25519 (vulnerable to Shor's algorithm on a CRQC).
    #[default]
    #[serde(rename = "ed25519")]
    Ed25519 = 1,
    /// Post-quantum NIST FIPS 204 ML-DSA-65 (primary BotCoin PQ signature scheme).
    #[serde(rename = "ml-dsa-65")]
    MlDsa65 = 2,
}

impl SignatureAlgorithm {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Ed25519),
            2 => Some(Self::MlDsa65),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn is_quantum_resistant(self) -> bool {
        matches!(self, Self::MlDsa65)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa65 => "ml-dsa-65",
        }
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Build the FIPS 204 context string for BotCoin v2 transaction signing (25 bytes, <= 255 limit).
pub fn tx_signing_context(network: Network) -> [u8; 25] {
    let mut ctx = [0u8; 25];
    ctx[..21].copy_from_slice(ML_DSA_TX_CTX_PREFIX);
    ctx[21..25].copy_from_slice(&network.magic());
    ctx
}

/// Zeroizing NIST FIPS 204 ML-DSA-65 signing keypair derived deterministically from a 32-byte seed `ξ`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlDsa65Keypair {
    seed: [u8; ML_DSA_65_SEED_LEN],
}

impl MlDsa65Keypair {
    /// Generate a fresh ML-DSA-65 keypair using OS CSPRNG (`OsRng`).
    pub fn generate() -> Self {
        let mut seed = [0u8; ML_DSA_65_SEED_LEN];
        OsRng.fill_bytes(&mut seed);
        Self { seed }
    }

    /// Deterministically construct an ML-DSA-65 keypair from a 32-byte seed `ξ` (FIPS 204 KeyGen).
    pub fn from_seed(seed: [u8; ML_DSA_65_SEED_LEN]) -> Self {
        Self { seed }
    }

    pub fn seed(&self) -> &[u8; ML_DSA_65_SEED_LEN] {
        &self.seed
    }

    fn signing_key(&self) -> MlDsaSigningKey<MlDsa65> {
        let mut s = MlDsaSeed::from(self.seed);
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&s);
        s.as_mut_slice().zeroize();
        sk
    }

    /// SHA-256 fingerprint of the expanded 4,032-byte FIPS 204 signing key (for NIST KAT verification
    /// without exporting raw secret key bytes).
    #[allow(deprecated)]
    pub fn expanded_sk_sha256(&self) -> [u8; 32] {
        let sk = self.signing_key();
        let mut expanded = sk.expanded_key().to_expanded();
        let digest: [u8; 32] = Sha256::digest(expanded.as_slice()).into();
        expanded.as_mut_slice().zeroize();
        digest
    }

    /// Encode the 1,952-byte FIPS 204 ML-DSA-65 public (verifying) key.
    pub fn verifying_key_bytes(&self) -> Vec<u8> {
        let sk = self.signing_key();
        let vk = sk.verifying_key();
        vk.encode().as_slice().to_vec()
    }

    /// Produce a deterministic 3,309-byte FIPS 204 ML-DSA-65 signature over `msg` bound to `ctx`.
    pub fn sign_with_context(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        if ctx.len() > 255 {
            return Err(Error::Signature);
        }
        let sk = self.signing_key();
        let sig = sk
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .map_err(|_| Error::Signature)?;
        let encoded = sig.encode();
        debug_assert_eq!(encoded.as_slice().len(), ML_DSA_65_SIG_LEN);
        Ok(encoded.as_slice().to_vec())
    }
}

/// Strictly verify a 3,309-byte FIPS 204 ML-DSA-65 signature against a 1,952-byte public key,
/// message `msg`, and domain context `ctx`.
pub fn ml_dsa_65_verify(pk_bytes: &[u8], msg: &[u8], ctx: &[u8], sig_bytes: &[u8]) -> Result<()> {
    if pk_bytes.len() != ML_DSA_65_PK_LEN || sig_bytes.len() != ML_DSA_65_SIG_LEN || ctx.len() > 255
    {
        return Err(Error::Signature);
    }
    let enc_vk =
        EncodedVerifyingKey::<MlDsa65>::try_from(pk_bytes).map_err(|_| Error::Signature)?;
    let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc_vk);
    let sig = MlDsaSignature::<MlDsa65>::try_from(sig_bytes).map_err(|_| Error::Signature)?;
    if vk.verify_with_context(msg, ctx, &sig) {
        Ok(())
    } else {
        Err(Error::Signature)
    }
}

/// Deterministic FIPS 204 ML-DSA-65 signing from an expanded 4,032-byte secret key
/// (used for official NIST ACVP SigGen Known-Answer Tests; secret copy is zeroized immediately).
#[allow(deprecated)]
pub fn ml_dsa_65_sign_expanded_deterministic(
    expanded_sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>> {
    if expanded_sk.len() != ML_DSA_65_SK_LEN || ctx.len() > 255 {
        return Err(Error::Signature);
    }
    let mut enc =
        ExpandedSigningKeyBytes::<MlDsa65>::try_from(expanded_sk).map_err(|_| Error::Signature)?;
    let esk = ExpandedSigningKey::<MlDsa65>::from_expanded(&enc);
    enc.as_mut_slice().zeroize();
    let sig = esk
        .sign_deterministic(msg, ctx)
        .map_err(|_| Error::Signature)?;
    let encoded = sig.encode();
    debug_assert_eq!(encoded.as_slice().len(), ML_DSA_65_SIG_LEN);
    Ok(encoded.as_slice().to_vec())
}

/// Zeroizing NIST FIPS 203 ML-KEM-768 decapsulation keypair derived from a 64-byte `(d || z)` seed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem768Keypair {
    seed: [u8; ML_KEM_768_SEED_LEN],
}

impl MlKem768Keypair {
    /// Generate a fresh ML-KEM-768 keypair using OS CSPRNG (`OsRng`).
    pub fn generate() -> Self {
        let mut seed = [0u8; ML_KEM_768_SEED_LEN];
        OsRng.fill_bytes(&mut seed);
        Self { seed }
    }

    /// Deterministically construct an ML-KEM-768 keypair from 64-byte FIPS 203 seed `(d || z)`.
    pub fn from_seed(seed: [u8; ML_KEM_768_SEED_LEN]) -> Self {
        Self { seed }
    }

    fn decapsulation_key(&self) -> DecapsulationKey<MlKem768> {
        let mut s = MlKemSeed::from(self.seed);
        let dk = DecapsulationKey::<MlKem768>::new(&s);
        s.as_mut_slice().zeroize();
        dk
    }

    /// SHA-256 fingerprint of the expanded 2,400-byte FIPS 203 decapsulation key (for NIST KAT
    /// verification without exporting raw secret key material).
    #[allow(deprecated)]
    pub fn expanded_dk_sha256(&self) -> [u8; 32] {
        let dk = self.decapsulation_key();
        let mut expanded = dk.to_expanded_bytes();
        let digest: [u8; 32] = Sha256::digest(expanded.as_slice()).into();
        expanded.as_mut_slice().zeroize();
        digest
    }

    /// Return the 1,184-byte FIPS 203 ML-KEM-768 encapsulation (public) key.
    pub fn encapsulation_key_bytes(&self) -> Vec<u8> {
        let dk = self.decapsulation_key();
        dk.encapsulation_key().to_bytes().as_slice().to_vec()
    }

    /// Decapsulate a 1,088-byte ML-KEM-768 ciphertext into a 32-byte shared secret.
    /// Per FIPS 203 implicit rejection, a tampered ciphertext produces a pseudorandom
    /// rejection secret (never matching the sender's shared secret) without leaking timing info.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; ML_KEM_768_SS_LEN]> {
        if ciphertext.len() != ML_KEM_768_CT_LEN {
            return Err(Error::Signature);
        }
        let ct = Ciphertext::<MlKem768>::try_from(ciphertext).map_err(|_| Error::Signature)?;
        let dk = self.decapsulation_key();
        let ss = dk.decapsulate(&ct);
        let mut out = [0u8; ML_KEM_768_SS_LEN];
        out.copy_from_slice(ss.as_slice());
        Ok(out)
    }
}

/// Encapsulate a fresh random 32-byte shared secret to a 1,184-byte ML-KEM-768 public key.
/// Returns `(ciphertext_1088_bytes, shared_secret_32_bytes)`.
pub fn ml_kem_768_encapsulate(ek_bytes: &[u8]) -> Result<(Vec<u8>, [u8; ML_KEM_768_SS_LEN])> {
    if ek_bytes.len() != ML_KEM_768_EK_LEN {
        return Err(Error::Signature);
    }
    let ek_arr = ml_kem::array::Array::try_from(ek_bytes).map_err(|_| Error::Signature)?;
    let ek = EncapsulationKey::<MlKem768>::new(&ek_arr).map_err(|_| Error::Signature)?;
    let (ct, ss) = ek.encapsulate();
    let mut out = [0u8; ML_KEM_768_SS_LEN];
    out.copy_from_slice(ss.as_slice());
    Ok((ct.as_slice().to_vec(), out))
}

/// Deterministic FIPS 203 ML-KEM-768 encapsulation using explicit 32-byte randomness `m`
/// (used for official NIST ACVP Known-Answer Tests).
pub fn ml_kem_768_encapsulate_deterministic(
    ek_bytes: &[u8],
    m: &[u8; 32],
) -> Result<(Vec<u8>, [u8; ML_KEM_768_SS_LEN])> {
    if ek_bytes.len() != ML_KEM_768_EK_LEN {
        return Err(Error::Signature);
    }
    let ek_arr = ml_kem::array::Array::try_from(ek_bytes).map_err(|_| Error::Signature)?;
    let ek = EncapsulationKey::<MlKem768>::new(&ek_arr).map_err(|_| Error::Signature)?;
    let m_arr = B32::from(*m);
    let (ct, ss) = ek.encapsulate_deterministic(&m_arr);
    let mut out = [0u8; ML_KEM_768_SS_LEN];
    out.copy_from_slice(ss.as_slice());
    Ok((ct.as_slice().to_vec(), out))
}

/// FIPS 203 ML-KEM-768 decapsulation from an expanded 2,400-byte decapsulation key
/// (used for official NIST ACVP Decapsulation Known-Answer Tests; secret copy is zeroized).
#[allow(deprecated)]
pub fn ml_kem_768_decapsulate_expanded(
    expanded_dk: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; ML_KEM_768_SS_LEN]> {
    if expanded_dk.len() != ML_KEM_768_DK_LEN || ciphertext.len() != ML_KEM_768_CT_LEN {
        return Err(Error::Signature);
    }
    let mut dk_arr = ExpandedDecapsulationKey::<MlKem768>::try_from(expanded_dk)
        .map_err(|_| Error::Signature)?;
    let dk =
        DecapsulationKey::<MlKem768>::from_expanded_bytes(&dk_arr).map_err(|_| Error::Signature)?;
    dk_arr.as_mut_slice().zeroize();
    let ct = Ciphertext::<MlKem768>::try_from(ciphertext).map_err(|_| Error::Signature)?;
    let ss = dk.decapsulate(&ct);
    let mut out = [0u8; ML_KEM_768_SS_LEN];
    out.copy_from_slice(ss.as_slice());
    Ok(out)
}
