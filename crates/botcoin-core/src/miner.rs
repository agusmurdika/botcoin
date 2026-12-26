use crate::address::Address;
use crate::block::{compute_merkle_root, Block, BlockHeader, BLOCK_HEADER_BYTES};
use crate::chain::Blockchain;
use crate::error::{Error, Result};
use crate::mempool::Mempool;
use crate::tx::Transaction;
use crate::uint256::{sha256d, Hash256, U256};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

/// Result returned by a successful CPU mining run.
#[derive(Clone, Debug)]
pub struct MinedBlock {
    pub block: Block,
    pub hash: Hash256,
    pub hashes_tried: u64,
    pub total_fees: u64,
    pub subsidy: u64,
}

/// Construct a valid candidate block template from the current chain tip and mempool,
/// selecting highest fee-rate transactions, computing exact fees + subsidy, and setting
/// the exact required `bits` and valid timestamp (`max(now, mtp + 1)`).
pub fn build_block_template(
    chain: &Blockchain,
    mempool: Option<&Mempool>,
    miner_address: &Address,
    now: u64,
    coinbase_tag: &[u8],
) -> Result<(Block, u64, u64)> {
    if miner_address.network != chain.network() {
        return Err(Error::InvalidAddress(format!(
            "miner address is for {}, chain is {}",
            miner_address.network,
            chain.network()
        )));
    }
    let tip_hash = chain.tip_hash();
    let next_height = chain.height() + 1;
    let mtp = chain.median_time_past(tip_hash);
    let timestamp = now.max(mtp.saturating_add(1));
    let bits = chain.next_work_required(tip_hash, timestamp)?;
    let subsidy = chain.params().subsidy(next_height);

    // Reserve header + worst-case coinbase bytes before filling mempool transactions.
    let reserved_bytes = BLOCK_HEADER_BYTES + 512;
    let (selected_txs, total_fees) = match mempool {
        Some(mp) => mp.select_for_block(chain.utxos(), next_height, mtp, reserved_bytes),
        None => (Vec::new(), 0),
    };

    let reward = subsidy.checked_add(total_fees).ok_or(Error::Overflow)?;
    let coinbase = Transaction::coinbase(next_height, reward, miner_address, coinbase_tag.to_vec());
    let mut transactions = Vec::with_capacity(1 + selected_txs.len());
    transactions.push(coinbase);
    transactions.extend(selected_txs);

    let (merkle_root, mutated) = compute_merkle_root(&transactions);
    if mutated {
        return Err(Error::InvalidBlock(
            "merkle mutation detected in block template".into(),
        ));
    }

    let header = BlockHeader {
        version: 1,
        previous_hash: tip_hash,
        merkle_root,
        timestamp,
        bits,
        nonce: 0,
    };
    Ok((
        Block {
            header,
            transactions,
        },
        subsidy,
        total_fees,
    ))
}

/// Perform real SHA-256d Proof-of-Work CPU mining on `header` using `threads` worker threads.
/// Operates directly on the canonical 88-byte header buffer for maximum hashing throughput.
/// Can be cancelled early via `cancel` (e.g. when a peer announces a new block at the same height).
pub fn mine_header(
    header: &BlockHeader,
    threads: usize,
    cancel: Option<Arc<AtomicBool>>,
) -> Option<(BlockHeader, Hash256, u64)> {
    let (target, negative, overflow) = U256::from_compact(header.bits);
    if negative || overflow || target.is_zero() {
        return None;
    }
    let threads = threads.max(1);
    let cancel_flag = cancel.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let found_flag = Arc::new(AtomicBool::new(false));
    let total_hashes = Arc::new(AtomicU64::new(0));
    let target_be = target.to_be_bytes();

    if threads == 1 {
        let mut buf = header.serialize_bytes();
        let mut nonce = header.nonce;
        let mut tried = 0u64;
        loop {
            if tried & 0x3fff == 0 && cancel_flag.load(Ordering::Relaxed) {
                return None;
            }
            buf[80..88].copy_from_slice(&nonce.to_le_bytes());
            let hash = sha256d(&buf);
            tried += 1;
            if hash <= target_be {
                let mut solved = header.clone();
                solved.nonce = nonce;
                return Some((solved, Hash256(hash), tried));
            }
            nonce = nonce.wrapping_add(1);
            if nonce == header.nonce {
                return None;
            }
        }
    }

    let stride = threads as u64;
    let base_buf = header.serialize_bytes();
    let start_nonce = header.nonce;

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let cancel_c = Arc::clone(&cancel_flag);
        let found_c = Arc::clone(&found_flag);
        let total_c = Arc::clone(&total_hashes);
        handles.push(thread::spawn(move || {
            let mut buf = base_buf;
            let mut nonce = start_nonce.wrapping_add(tid as u64);
            let mut local_tried = 0u64;
            loop {
                if local_tried & 0x3fff == 0
                    && (found_c.load(Ordering::Relaxed) || cancel_c.load(Ordering::Relaxed))
                {
                    total_c.fetch_add(local_tried, Ordering::Relaxed);
                    return None;
                }
                buf[80..88].copy_from_slice(&nonce.to_le_bytes());
                let hash = sha256d(&buf);
                local_tried += 1;
                if hash <= target_be {
                    found_c.store(true, Ordering::Release);
                    total_c.fetch_add(local_tried, Ordering::Relaxed);
                    return Some((nonce, Hash256(hash)));
                }
                nonce = nonce.wrapping_add(stride);
            }
        }));
    }

    let mut winning: Option<(u64, Hash256)> = None;
    for h in handles {
        if let Ok(Some(res)) = h.join() {
            if winning.is_none() {
                winning = Some(res);
            }
        }
    }

    winning.map(|(nonce, hash)| {
        let mut solved = header.clone();
        solved.nonce = nonce;
        (solved, hash, total_hashes.load(Ordering::Relaxed))
    })
}

/// Build a block template and mine it on CPU using `threads` threads.
pub fn mine_block_template(
    chain: &Blockchain,
    mempool: Option<&Mempool>,
    miner_address: &Address,
    now: u64,
    threads: usize,
    coinbase_tag: &[u8],
    cancel: Option<Arc<AtomicBool>>,
) -> Result<Option<MinedBlock>> {
    let (mut block, subsidy, total_fees) =
        build_block_template(chain, mempool, miner_address, now, coinbase_tag)?;
    let Some((solved_header, hash, hashes_tried)) = mine_header(&block.header, threads, cancel)
    else {
        return Ok(None);
    };
    block.header = solved_header;
    Ok(Some(MinedBlock {
        block,
        hash,
        hashes_tried,
        total_fees,
        subsidy,
    }))
}
