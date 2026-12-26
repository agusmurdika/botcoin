use crate::error::{Error, Result};
use crate::params::ConsensusParams;
use crate::tx::Transaction;
use crate::uint256::{sha256d, Hash256, U256};
use serde::{Deserialize, Serialize};

/// Canonical serialized size of a BotCoin `BlockHeader` in bytes:
/// version (4) + previous_hash (32) + merkle_root (32) + timestamp (8) + bits (4) + nonce (8) = 88.
pub const BLOCK_HEADER_BYTES: usize = 88;

/// BotCoin block header hashed directly in canonical 88-byte little-endian binary format.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: u32,
    pub previous_hash: Hash256,
    pub merkle_root: Hash256,
    pub timestamp: u64,
    pub bits: u32,
    pub nonce: u64,
}

impl BlockHeader {
    /// Deterministic 88-byte canonical binary representation hashed by SHA-256d.
    pub fn serialize_bytes(&self) -> [u8; BLOCK_HEADER_BYTES] {
        let mut buf = [0u8; BLOCK_HEADER_BYTES];
        buf[0..4].copy_from_slice(&self.version.to_le_bytes());
        buf[4..36].copy_from_slice(self.previous_hash.as_bytes());
        buf[36..68].copy_from_slice(self.merkle_root.as_bytes());
        buf[68..76].copy_from_slice(&self.timestamp.to_le_bytes());
        buf[76..80].copy_from_slice(&self.bits.to_le_bytes());
        buf[80..88].copy_from_slice(&self.nonce.to_le_bytes());
        buf
    }

    /// Compute block header hash (`SHA256d(canonical_88_bytes)`).
    pub fn hash(&self) -> Hash256 {
        Hash256::sha256d(&self.serialize_bytes())
    }

    /// Expected work represented by `self.bits`.
    pub fn work(&self) -> U256 {
        U256::block_work(self.bits)
    }

    /// Verify that `self.bits` decodes to a valid target `<= pow_limit` and `hash <= target`.
    pub fn check_pow(&self, params: &ConsensusParams) -> Result<()> {
        check_proof_of_work(self.hash(), self.bits, params)
    }
}

/// Full BotCoin block containing header and ordered transactions (coinbase at index 0).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> Hash256 {
        self.header.hash()
    }

    /// Canonical serialized size of header + transactions (used for `MAX_BLOCK_SIZE` consensus rule).
    pub fn serialized_size(&self) -> usize {
        let tx_bytes: usize = self
            .transactions
            .iter()
            .map(|tx| 4 + tx.serialized_size())
            .sum();
        BLOCK_HEADER_BYTES + 4 + tx_bytes
    }

    pub fn verify_merkle_root(&self) -> Result<()> {
        if self.transactions.is_empty() {
            return Err(Error::InvalidBlock("block has no transactions".into()));
        }
        let (root, mutated) = compute_merkle_root(&self.transactions);
        if mutated {
            return Err(Error::InvalidBlock(
                "merkle tree mutation detected (duplicate adjacent hashes)".into(),
            ));
        }
        if root != self.header.merkle_root {
            return Err(Error::InvalidBlock("merkle root mismatch".into()));
        }
        Ok(())
    }
}

/// Compute SHA-256d Merkle root with CVE-2012-2459 mutation detection (matching Bitcoin Core's
/// `ComputeMerkleRoot` in `src/consensus/merkle.cpp`).
pub fn compute_merkle_root(txs: &[Transaction]) -> (Hash256, bool) {
    if txs.is_empty() {
        return (Hash256::ZERO, false);
    }
    let mut layer: Vec<Hash256> = txs.iter().map(|t| t.txid()).collect();
    let mut mutated = false;
    while layer.len() > 1 {
        for pair in layer.as_chunks::<2>().0 {
            if pair[0] == pair[1] {
                mutated = true;
            }
        }
        if !layer.len().is_multiple_of(2) {
            let last = *layer.last().unwrap();
            layer.push(last);
        }
        let mut next = Vec::with_capacity(layer.len() / 2);
        for pair in layer.as_chunks::<2>().0 {
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(pair[0].as_bytes());
            combined[32..].copy_from_slice(pair[1].as_bytes());
            next.push(Hash256(sha256d(&combined)));
        }
        layer = next;
    }
    (layer[0], mutated)
}

/// Verify compact target `bits` and `hash <= target <= pow_limit` (Bitcoin Core `CheckProofOfWorkImpl`).
pub fn check_proof_of_work(hash: Hash256, bits: u32, params: &ConsensusParams) -> Result<()> {
    let (target, negative, overflow) = U256::from_compact(bits);
    if negative || overflow || target.is_zero() {
        return Err(Error::InvalidHeader(format!(
            "invalid compact target bits 0x{bits:08x}"
        )));
    }
    if target > params.pow_limit() {
        return Err(Error::InvalidHeader(format!(
            "target 0x{bits:08x} exceeds network pow limit"
        )));
    }
    if hash.to_u256() > target {
        return Err(Error::InvalidHeader(format!(
            "hash {} exceeds target for bits 0x{bits:08x}",
            hash
        )));
    }
    Ok(())
}

/// Calculate next difficulty `nBits` at a retarget boundary (Bitcoin Core `CalculateNextWorkRequired`),
/// clamped to `[target_timespan / 4, target_timespan * 4]` and bounded by `pow_limit`.
pub fn calculate_next_work_required(
    last_timestamp: u64,
    first_timestamp: u64,
    base_bits: u32,
    params: &ConsensusParams,
) -> u32 {
    if params.no_retargeting {
        return base_bits;
    }
    let target_timespan = params.target_timespan();
    let min_timespan = (target_timespan / 4).max(1);
    let max_timespan = target_timespan * 4;

    let raw_timespan = last_timestamp.saturating_sub(first_timestamp);
    let actual_timespan = raw_timespan.clamp(min_timespan, max_timespan);

    let (base_target, neg, ovf) = U256::from_compact(base_bits);
    if neg || ovf || base_target.is_zero() {
        return params.pow_limit_bits;
    }

    let mut new_target = base_target.mul_div_u64(actual_timespan, target_timespan);
    let pow_limit = params.pow_limit();
    if new_target > pow_limit {
        new_target = pow_limit;
    }
    if new_target.is_zero() {
        new_target = U256::ONE;
    }
    new_target.to_compact()
}

/// Compute required compact `bits` for the block at `parent_height + 1`, modeled on Bitcoin Core's
/// `GetNextWorkRequired` (including Testnet min-difficulty exception and BIP-94 period-start bits).
pub fn get_next_work_required<F>(
    parent_height: u64,
    parent_timestamp: u64,
    parent_bits: u32,
    new_block_timestamp: u64,
    params: &ConsensusParams,
    get_ancestor: F,
) -> u32
where
    F: Fn(u64) -> Option<(u64, u32)>,
{
    let next_height = parent_height + 1;
    let interval = params.difficulty_interval;

    if !next_height.is_multiple_of(interval) {
        if params.allow_min_difficulty_blocks {
            // Testnet rule: if block took > 2 * target_block_secs, allow minimum difficulty.
            if new_block_timestamp > parent_timestamp.saturating_add(params.target_block_secs * 2) {
                return params.pow_limit_bits;
            }
            // Otherwise walk back to the last non-min-difficulty block in this period.
            let mut h = parent_height;
            let mut bits = parent_bits;
            while h > 0 && !h.is_multiple_of(interval) && bits == params.pow_limit_bits {
                h -= 1;
                if let Some((_, anc_bits)) = get_ancestor(h) {
                    bits = anc_bits;
                } else {
                    break;
                }
            }
            return bits;
        }
        return parent_bits;
    }

    // Retarget boundary: look back to first block of the just-completed difficulty epoch.
    let first_height = parent_height.saturating_sub(interval - 1);
    let (first_timestamp, first_bits) =
        get_ancestor(first_height).unwrap_or((parent_timestamp, parent_bits));

    // BIP-94 rule: preserve real difficulty from the first block of the period when enabled.
    let base_bits = if params.enforce_timewarp_protection {
        first_bits
    } else {
        parent_bits
    };
    calculate_next_work_required(parent_timestamp, first_timestamp, base_bits, params)
}
