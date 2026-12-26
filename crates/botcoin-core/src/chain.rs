use crate::block::{check_proof_of_work, get_next_work_required, Block, BlockHeader};
use crate::error::{Error, Result};
use crate::params::{ConsensusParams, Network, MAX_FUTURE_BLOCK_TIME, MAX_TIMEWARP_SECS};
use crate::storage::{backup_legacy_json, resolve_db_path, ChainStore, MigrationReport};
use crate::tx::{OutPoint, Transaction};
use crate::uint256::{Hash256, U256};
use crate::utxo::{BlockUndo, Coin, TxUndo, UtxoSet};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Maximum number of orphan blocks held in memory (anti-DoS cap).
pub const MAX_ORPHAN_BLOCKS: usize = 64;

/// Metadata for every known block header/block in the block tree.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockIndexEntry {
    pub hash: Hash256,
    pub header: BlockHeader,
    pub height: u64,
    pub chain_work: U256,
    pub has_full_block: bool,
}

/// Outcome of submitting a block to `Blockchain::add_block`.
#[derive(Clone, Debug)]
pub enum AddBlockOutcome {
    /// Block was already known.
    Duplicate,
    /// Block extended the active tip.
    Extended {
        hash: Hash256,
        height: u64,
        orphans_connected: usize,
    },
    /// Block was stored on a valid side branch with less or equal cumulative work.
    SideBranch { hash: Hash256, height: u64 },
    /// Chain reorganized to a heavier valid branch; returns transactions disconnected from the old tip
    /// so the caller can re-add valid ones to the mempool.
    Reorganized {
        new_tip: Hash256,
        new_height: u64,
        reorg_depth: u64,
        disconnected_txs: Vec<Transaction>,
        orphans_connected: usize,
    },
    /// Block's parent is unknown; buffered in bounded orphan pool.
    Orphan {
        hash: Hash256,
        missing_parent: Hash256,
    },
}

/// Legacy JSON persisted representation (kept for safe migration & export compatibility).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedChain {
    version: u32,
    network: Network,
    blocks: Vec<Block>,
}

/// Delta of UTXO additions and removals produced when connecting a single block.
struct ConnectDelta {
    undo: BlockUndo,
    spent_outpoints: Vec<OutPoint>,
    created_utxos: Vec<(OutPoint, Coin)>,
}

/// Result of a successful candidate reorganization before atomic commit.
struct ReorgPlan {
    lca_height: usize,
    reorg_depth: u64,
    new_branch: Vec<(u64, Hash256)>,
    new_undos: Vec<(Hash256, BlockUndo)>,
    disconnected_txs: Vec<Transaction>,
    candidate_utxos: UtxoSet,
    candidate_issued: u64,
    utxo_removals: Vec<OutPoint>,
    utxo_insertions: Vec<(OutPoint, Coin)>,
}

/// Full validating BotCoin blockchain with block-tree storage, cumulative-work fork choice,
/// automatic reorganization with undo data, bounded orphan buffer, full UTXO tracking,
/// and optional ACID `redb` persistence.
#[derive(Clone, Debug)]
pub struct Blockchain {
    params: ConsensusParams,
    index: HashMap<Hash256, BlockIndexEntry>,
    blocks: HashMap<Hash256, Block>,
    /// Active main-chain hashes ordered by height `0..=tip_height`.
    active_chain: Vec<Hash256>,
    /// Active UTXO set corresponding to `active_chain.last()`.
    utxos: UtxoSet,
    /// Undo records for every block in `active_chain` (needed for reorgs).
    undos: HashMap<Hash256, BlockUndo>,
    /// Blocks permanently marked consensus-invalid (prevents repeated DoS validation).
    invalid_blocks: HashSet<Hash256>,
    /// Bounded orphan pool: hash -> Block, plus FIFO eviction queue.
    orphans: HashMap<Hash256, Block>,
    orphan_order: VecDeque<Hash256>,
    /// Cumulative coinbase issuance along the active chain (for supply cap enforcement).
    total_issued: u64,
    /// Optional embedded `redb` ACID store. When attached, every state transition commits atomically.
    store: Option<ChainStore>,
}

impl Blockchain {
    /// Create a fresh in-memory blockchain starting from the deterministic Genesis block of `params`.
    pub fn new(params: ConsensusParams) -> Self {
        let genesis = params.genesis_block();
        let genesis_hash = genesis.hash();
        let genesis_work = genesis.header.work();

        let mut utxos = UtxoSet::new();
        let mut total_issued = 0u64;
        if let Some(cb) = genesis.transactions.first() {
            let txid = cb.txid();
            for (vout, out) in cb.outputs.iter().enumerate() {
                total_issued = total_issued.saturating_add(out.value);
                utxos.insert(
                    OutPoint {
                        txid,
                        vout: vout as u32,
                    },
                    Coin {
                        output: out.clone(),
                        height: 0,
                        coinbase: true,
                    },
                );
            }
        }

        let mut index = HashMap::new();
        index.insert(
            genesis_hash,
            BlockIndexEntry {
                hash: genesis_hash,
                header: genesis.header.clone(),
                height: 0,
                chain_work: genesis_work,
                has_full_block: true,
            },
        );
        let mut blocks = HashMap::new();
        blocks.insert(genesis_hash, genesis);
        let mut undos = HashMap::new();
        undos.insert(genesis_hash, BlockUndo::default());

        Self {
            params,
            index,
            blocks,
            active_chain: vec![genesis_hash],
            utxos,
            undos,
            invalid_blocks: HashSet::new(),
            orphans: HashMap::new(),
            orphan_order: VecDeque::new(),
            total_issued,
            store: None,
        }
    }

    pub fn for_network(network: Network) -> Self {
        Self::new(ConsensusParams::for_network(network))
    }

    /// Open a blockchain backed by `redb` at `path` (supports a data directory, a `.redb` file,
    /// or automatic safe migration from an existing legacy `.json` file).
    /// Fast startup loads directly from `redb` without replaying all historical signatures.
    pub fn open_or_create(path: impl AsRef<Path>, network: Network) -> Result<Self> {
        let path = path.as_ref();
        let params = ConsensusParams::for_network(network);
        let db_path = resolve_db_path(path);

        // If the user passed an existing legacy `.json` path and the `.redb` DB does not yet exist,
        // perform a safe, backup-protected, replay-verified automatic migration.
        if path.extension().and_then(|e| e.to_str()) == Some("json")
            && path.exists()
            && !db_path.exists()
        {
            let _report = Self::migrate_json_to_redb(path, &db_path, network)?;
        }

        let store = ChainStore::open(&db_path)?;
        if store.is_initialized()? {
            let loaded = store.load_fast(&params)?;
            Ok(Self {
                params,
                index: loaded.index,
                blocks: loaded.blocks,
                active_chain: loaded.active_chain,
                utxos: loaded.utxos,
                undos: loaded.undos,
                invalid_blocks: loaded.invalid_blocks,
                orphans: HashMap::new(),
                orphan_order: VecDeque::new(),
                total_issued: loaded.total_issued,
                store: Some(store),
            })
        } else {
            let mut chain = Self::new(params.clone());
            store.write_full_state(
                &params,
                &chain.index,
                &chain.blocks,
                &chain.active_chain,
                &chain.utxos,
                &chain.undos,
                &chain.invalid_blocks,
                chain.total_issued,
            )?;
            chain.store = Some(store);
            Ok(chain)
        }
    }

    /// Migrate a legacy JSON chain file into an ACID `redb` database safely:
    /// 1. Creates a durable fsynced backup of the JSON file.
    /// 2. Replays every block from Genesis with full consensus & signature verification.
    /// 3. Writes verified state atomically into `target_db`.
    /// 4. Re-opens `target_db`, runs a full consensus replay verification, and confirms
    ///    exact 1-to-1 equality of tip hash, height, chainwork, total_issued, and UTXO set.
    ///
    /// Original JSON and backup are never deleted.
    pub fn migrate_json_to_redb(
        source_json: impl AsRef<Path>,
        target_db: impl AsRef<Path>,
        network: Network,
    ) -> Result<MigrationReport> {
        let src = source_json.as_ref();
        let dst = target_db.as_ref();
        if !src.exists() {
            return Err(Error::Storage(format!(
                "source JSON file '{}' does not exist",
                src.display()
            )));
        }

        // 1. Durable backup BEFORE touching target database.
        let backup_json = backup_legacy_json(src)?;

        // 2. Load & replay every block from genesis through full consensus verification.
        let verified_chain = Self::load_legacy_json(src, network)?;

        // 3. Write atomically into a temporary redb file and rename on success so failed migrations
        //    never leave a half-written database.
        let tmp_db = dst.with_file_name(format!(
            ".{}.migrating.{}.redb",
            dst.file_stem().and_then(|n| n.to_str()).unwrap_or("chain"),
            std::process::id()
        ));
        if tmp_db.exists() {
            let _ = fs::remove_file(&tmp_db);
        }

        let write_result = (|| -> Result<MigrationReport> {
            let store = ChainStore::open(&tmp_db)?;
            store.write_full_state(
                verified_chain.params(),
                &verified_chain.index,
                &verified_chain.blocks,
                &verified_chain.active_chain,
                &verified_chain.utxos,
                &verified_chain.undos,
                &verified_chain.invalid_blocks,
                verified_chain.total_issued,
            )?;
            drop(store);

            // 4. Re-open migrated DB and verify integrity + full consensus replay!
            let reopened = Self::open_or_create(&tmp_db, network)?;
            reopened.validate_full_chain()?;
            if reopened.tip_hash() != verified_chain.tip_hash()
                || reopened.height() != verified_chain.height()
                || reopened.tip_work() != verified_chain.tip_work()
                || reopened.total_issued() != verified_chain.total_issued()
                || reopened.utxos() != verified_chain.utxos()
            {
                return Err(Error::Storage(
                    "migrated database state diverged from replayed JSON source".into(),
                ));
            }
            drop(reopened);

            if let Some(parent) = dst.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::rename(&tmp_db, dst)?;

            Ok(MigrationReport {
                source_json: src.to_path_buf(),
                backup_json: backup_json.clone(),
                target_db: dst.to_path_buf(),
                network,
                height: verified_chain.height(),
                tip_hash: verified_chain.tip_hash(),
                utxo_count: verified_chain.utxos.len(),
                total_issued: verified_chain.total_issued,
                verified_by_replay: true,
            })
        })();

        if write_result.is_err() && tmp_db.exists() {
            let _ = fs::remove_file(&tmp_db);
        }
        write_result
    }

    /// Return a detached in-memory clone (used for mining templates without locking the DB).
    pub fn snapshot_in_memory(&self) -> Self {
        let mut copy = self.clone();
        copy.store = None;
        copy
    }

    pub fn store(&self) -> Option<&ChainStore> {
        self.store.as_ref()
    }

    pub fn db_size_bytes(&self) -> u64 {
        self.store.as_ref().map(|s| s.db_size_bytes()).unwrap_or(0)
    }

    pub fn params(&self) -> &ConsensusParams {
        &self.params
    }

    pub fn network(&self) -> Network {
        self.params.network
    }

    pub fn genesis_hash(&self) -> Hash256 {
        self.active_chain[0]
    }

    pub fn height(&self) -> u64 {
        (self.active_chain.len() - 1) as u64
    }

    /// Highest header height known across all branches (active + headers-first sync).
    pub fn headers_height(&self) -> u64 {
        self.index.values().map(|e| e.height).max().unwrap_or(0)
    }

    pub fn tip_hash(&self) -> Hash256 {
        *self.active_chain.last().expect("chain always has genesis")
    }

    pub fn tip(&self) -> &Block {
        self.blocks
            .get(&self.tip_hash())
            .expect("active tip always has full block")
    }

    pub fn tip_entry(&self) -> &BlockIndexEntry {
        self.index
            .get(&self.tip_hash())
            .expect("active tip always indexed")
    }

    pub fn tip_work(&self) -> U256 {
        self.tip_entry().chain_work
    }

    /// Real difficulty relative to this network's `pow_limit` (`pow_limit / current_target`).
    pub fn current_difficulty(&self) -> f64 {
        let (target, neg, ovf) = U256::from_compact(self.tip().header.bits);
        if neg || ovf || target.is_zero() {
            return 0.0;
        }
        let max_target = self.params.pow_limit().to_f64_lossy();
        let cur_target = target.to_f64_lossy();
        if cur_target <= 0.0 {
            0.0
        } else {
            max_target / cur_target
        }
    }

    /// Real network hashrate estimate in hashes/sec over the last `min(window, height)` blocks
    /// using cumulative chainwork delta divided by elapsed timestamp span (Bitcoin Core `GetNetworkHashPS`).
    pub fn network_hashrate_hps(&self, window: u64) -> f64 {
        let tip_height = self.height();
        if tip_height == 0 {
            return 0.0;
        }
        let lookback = window.max(1).min(tip_height);
        let start_height = tip_height - lookback;
        let tip = self.tip_entry();
        let Some(start_hash) = self.get_hash_at_height(start_height) else {
            return 0.0;
        };
        let Some(start_entry) = self.index.get(&start_hash) else {
            return 0.0;
        };
        let work_diff = tip
            .chain_work
            .checked_sub(start_entry.chain_work)
            .unwrap_or(U256::ZERO);
        let time_diff = tip
            .header
            .timestamp
            .saturating_sub(start_entry.header.timestamp)
            .max(1);
        work_diff.to_f64_lossy() / (time_diff as f64)
    }

    pub fn total_issued(&self) -> u64 {
        self.total_issued
    }

    pub fn utxos(&self) -> &UtxoSet {
        &self.utxos
    }

    pub fn block_count(&self) -> usize {
        self.active_chain.len()
    }

    pub fn known_block_count(&self) -> usize {
        self.blocks.len()
    }

    pub fn orphan_count(&self) -> usize {
        self.orphans.len()
    }

    pub fn contains_block(&self, hash: &Hash256) -> bool {
        self.blocks.contains_key(hash)
    }

    pub fn contains_header(&self, hash: &Hash256) -> bool {
        self.index.contains_key(hash)
    }

    pub fn is_invalid(&self, hash: &Hash256) -> bool {
        self.invalid_blocks.contains(hash)
    }

    pub fn get_block(&self, hash: &Hash256) -> Option<&Block> {
        self.blocks.get(hash)
    }

    pub fn get_entry(&self, hash: &Hash256) -> Option<&BlockIndexEntry> {
        self.index.get(hash)
    }

    pub fn get_hash_at_height(&self, height: u64) -> Option<Hash256> {
        self.active_chain.get(height as usize).copied()
    }

    pub fn get_block_at_height(&self, height: u64) -> Option<&Block> {
        self.get_hash_at_height(height)
            .and_then(|h| self.blocks.get(&h))
    }

    pub fn active_blocks(&self) -> Vec<&Block> {
        self.active_chain
            .iter()
            .filter_map(|h| self.blocks.get(h))
            .collect()
    }

    /// Look up a confirmed transaction on the active chain by `txid`, returning `(block_hash, height, tx)`.
    pub fn find_transaction(&self, txid: &Hash256) -> Option<(Hash256, u64, &Transaction)> {
        for (h, block_hash) in self.active_chain.iter().enumerate().rev() {
            if let Some(block) = self.blocks.get(block_hash) {
                for tx in &block.transactions {
                    if &tx.txid() == txid {
                        return Some((*block_hash, h as u64, tx));
                    }
                }
            }
        }
        None
    }

    /// Return `(spendable_balance, immature_balance, utxos)` for a BotCoin address.
    pub fn address_utxos(&self, address: &str) -> (u64, u64, Vec<(OutPoint, Coin)>) {
        let next_height = self.height().saturating_add(1);
        let mut spendable = 0u64;
        let mut immature = 0u64;
        let mut list = Vec::new();
        for (op, coin) in &self.utxos {
            if coin.output.address == address {
                if coin.coinbase
                    && next_height < coin.height.saturating_add(self.params.coinbase_maturity)
                {
                    immature = immature.saturating_add(coin.output.value);
                } else {
                    spendable = spendable.saturating_add(coin.output.value);
                }
                list.push((op.clone(), coin.clone()));
            }
        }
        (spendable, immature, list)
    }

    /// Compute Median Time Past (median of up to 11 consecutive ancestor timestamps ending at `hash`),
    /// matching Bitcoin Core's `CBlockIndex::GetMedianTimePast`.
    pub fn median_time_past(&self, hash: Hash256) -> u64 {
        let mut times = Vec::with_capacity(11);
        let mut cur = hash;
        for _ in 0..11 {
            let Some(entry) = self.index.get(&cur) else {
                break;
            };
            times.push(entry.header.timestamp);
            if entry.height == 0 {
                break;
            }
            cur = entry.header.previous_hash;
        }
        if times.is_empty() {
            return 0;
        }
        times.sort_unstable();
        times[times.len() / 2]
    }

    /// Get ancestor `(timestamp, bits)` at `target_height` walking back from `start_hash`.
    fn ancestor_info(&self, start_hash: Hash256, target_height: u64) -> Option<(u64, u32)> {
        let mut cur = self.index.get(&start_hash)?;
        if target_height > cur.height {
            return None;
        }
        if self.active_chain.get(cur.height as usize) == Some(&start_hash) {
            let h = self.active_chain.get(target_height as usize)?;
            let e = self.index.get(h)?;
            return Some((e.header.timestamp, e.header.bits));
        }
        while cur.height > target_height {
            cur = self.index.get(&cur.header.previous_hash)?;
        }
        Some((cur.header.timestamp, cur.header.bits))
    }

    /// Expected compact difficulty `bits` for the next block after `parent_hash` at `timestamp`.
    pub fn next_work_required(&self, parent_hash: Hash256, new_timestamp: u64) -> Result<u32> {
        let parent = self
            .index
            .get(&parent_hash)
            .ok_or_else(|| Error::InvalidHeader("unknown parent header".into()))?;
        Ok(get_next_work_required(
            parent.height,
            parent.header.timestamp,
            parent.header.bits,
            new_timestamp,
            &self.params,
            |h| self.ancestor_info(parent_hash, h),
        ))
    }

    /// Validate a standalone header against its parent, PoW target, difficulty retarget rules,
    /// MTP, future timestamp limit, and BIP-94 timewarp protection.
    pub fn validate_header(&self, header: &BlockHeader, now: u64) -> Result<BlockIndexEntry> {
        if header.version == 0 {
            return Err(Error::InvalidHeader("block version cannot be 0".into()));
        }
        let hash = header.hash();
        if self.invalid_blocks.contains(&hash) {
            return Err(Error::InvalidHeader(
                "header previously marked invalid".into(),
            ));
        }
        if self.invalid_blocks.contains(&header.previous_hash) {
            return Err(Error::InvalidHeader("parent block is invalid".into()));
        }
        let parent = self
            .index
            .get(&header.previous_hash)
            .ok_or_else(|| Error::InvalidHeader("missing parent header".into()))?;

        // 1. Verify Proof of Work against header's claimed bits and network pow_limit.
        check_proof_of_work(hash, header.bits, &self.params)?;

        // 2. Verify required difficulty matches consensus retarget rules.
        let expected_bits = self.next_work_required(parent.hash, header.timestamp)?;
        if header.bits != expected_bits {
            return Err(Error::InvalidHeader(format!(
                "incorrect difficulty bits: got 0x{:08x}, expected 0x{:08x}",
                header.bits, expected_bits
            )));
        }

        // 3. Timestamp rules: strictly greater than Median Time Past, and not too far in the future.
        let mtp = self.median_time_past(parent.hash);
        if header.timestamp <= mtp {
            return Err(Error::InvalidHeader(format!(
                "block timestamp {} must be greater than median-time-past {}",
                header.timestamp, mtp
            )));
        }
        if header.timestamp > now.saturating_add(MAX_FUTURE_BLOCK_TIME) {
            return Err(Error::InvalidHeader(format!(
                "block timestamp {} exceeds future limit (now={now})",
                header.timestamp
            )));
        }

        // 4. BIP-94 style timewarp protection at retarget boundaries.
        let height = parent.height.checked_add(1).ok_or(Error::Overflow)?;
        if self.params.enforce_timewarp_protection
            && height.is_multiple_of(self.params.difficulty_interval)
            && header.timestamp.saturating_add(MAX_TIMEWARP_SECS) < parent.header.timestamp
        {
            return Err(Error::InvalidHeader(format!(
                "timewarp rule violated at retarget height {height}: timestamp {} < parent {} - {}",
                header.timestamp, parent.header.timestamp, MAX_TIMEWARP_SECS
            )));
        }

        let chain_work = parent.chain_work.saturating_add(header.work());
        Ok(BlockIndexEntry {
            hash,
            header: header.clone(),
            height,
            chain_work,
            has_full_block: false,
        })
    }

    /// Add a validated header to the header index (used for headers-first P2P sync).
    pub fn add_header(&mut self, header: BlockHeader, now: u64) -> Result<BlockIndexEntry> {
        let hash = header.hash();
        if let Some(existing) = self.index.get(&hash) {
            return Ok(existing.clone());
        }
        let entry = self.validate_header(&header, now)?;
        if let Some(store) = &self.store {
            store.commit_header(&entry)?;
        }
        self.index.insert(hash, entry.clone());
        Ok(entry)
    }

    /// Build a Bitcoin Core-style exponential-backoff block locator from the active chain tip
    /// back to genesis (used in `getheaders` for fast P2P synchronization).
    pub fn block_locator(&self) -> Vec<Hash256> {
        let mut locator = Vec::new();
        let mut step = 1usize;
        let mut idx = self.active_chain.len().saturating_sub(1);
        loop {
            locator.push(self.active_chain[idx]);
            if idx == 0 {
                break;
            }
            if locator.len() >= 10 {
                step *= 2;
            }
            idx = idx.saturating_sub(step);
        }
        locator
    }

    /// Return up to `max_headers` headers following the first matching hash in `locator`
    /// along the active chain (stops if `stop_hash` is reached).
    pub fn headers_after_locator(
        &self,
        locator: &[Hash256],
        stop_hash: Hash256,
        max_headers: usize,
    ) -> Vec<BlockHeader> {
        let mut start_height = 0usize;
        for hash in locator {
            if let Some(entry) = self.index.get(hash) {
                if self.active_chain.get(entry.height as usize) == Some(hash) {
                    start_height = (entry.height as usize) + 1;
                    break;
                }
            }
        }
        let mut headers = Vec::new();
        for h in start_height..self.active_chain.len() {
            if headers.len() >= max_headers {
                break;
            }
            let hash = self.active_chain[h];
            if let Some(entry) = self.index.get(&hash) {
                headers.push(entry.header.clone());
            }
            if !stop_hash.is_zero() && hash == stop_hash {
                break;
            }
        }
        headers
    }

    /// Context-free block structure checks (size, tx count, merkle root, coinbase placement,
    /// duplicate txids, individual tx structure).
    fn validate_block_structure(&self, block: &Block, height: u64) -> Result<()> {
        if block.transactions.is_empty() {
            return Err(Error::InvalidBlock("block contains no transactions".into()));
        }
        if block.transactions.len() > self.params.max_block_txs {
            return Err(Error::InvalidBlock(format!(
                "block tx count {} exceeds limit {}",
                block.transactions.len(),
                self.params.max_block_txs
            )));
        }
        let size = block.serialized_size();
        if size > self.params.max_block_size {
            return Err(Error::InvalidBlock(format!(
                "block size {size} exceeds limit {}",
                self.params.max_block_size
            )));
        }

        block.verify_merkle_root()?;

        let mut seen_txids = BTreeSet::new();
        let mut total_pq_sigops = 0usize;
        for (idx, tx) in block.transactions.iter().enumerate() {
            tx.validate_structure(&self.params)?;
            tx.validate_activation_rules(&self.params, height)?;
            total_pq_sigops = total_pq_sigops.saturating_add(tx.pq_sigops());
            if total_pq_sigops > self.params.max_block_pq_sigops {
                return Err(Error::InvalidBlock(format!(
                    "block PQ sigops {total_pq_sigops} exceeds limit {}",
                    self.params.max_block_pq_sigops
                )));
            }
            if idx == 0 {
                if !tx.is_coinbase() {
                    return Err(Error::InvalidBlock(
                        "first transaction must be coinbase".into(),
                    ));
                }
                if tx.coinbase_height != Some(height) {
                    return Err(Error::InvalidBlock(format!(
                        "coinbase height {:?} does not match block height {height}",
                        tx.coinbase_height
                    )));
                }
            } else if tx.is_coinbase() {
                return Err(Error::InvalidBlock(
                    "multiple coinbase transactions in block".into(),
                ));
            }
            let txid = tx.txid();
            if !seen_txids.insert(txid) {
                return Err(Error::InvalidBlock(format!(
                    "duplicate txid {txid} in block"
                )));
            }
        }
        Ok(())
    }

    /// Connect a single block onto a mutable `(utxos, total_issued)` state, verifying every
    /// transaction's UTXO existence, coinbase maturity, locktime finality, strict Ed25519
    /// signatures, conservation of value, fee calculation, and total supply cap.
    fn connect_block_to_state(
        params: &ConsensusParams,
        block: &Block,
        height: u64,
        mtp: u64,
        utxos: &mut UtxoSet,
        total_issued: &mut u64,
    ) -> Result<ConnectDelta> {
        let mut total_fees = 0u64;
        let mut tx_undos = Vec::with_capacity(block.transactions.len().saturating_sub(1));
        let mut spent_outpoints = Vec::new();
        let mut created_in_block: HashMap<OutPoint, Coin> = HashMap::new();

        for (idx, tx) in block.transactions.iter().enumerate() {
            if idx == 0 {
                continue;
            }
            if !tx.is_final(height, mtp) {
                return Err(Error::InvalidTransaction(format!(
                    "tx {} is not final at height {height} / mtp {mtp}",
                    tx.txid()
                )));
            }
            let mut input_sum = 0u64;
            let mut spent_coins = Vec::with_capacity(tx.inputs.len());
            for (in_idx, inp) in tx.inputs.iter().enumerate() {
                let coin = utxos.remove(&inp.previous).ok_or_else(|| {
                    Error::InvalidTransaction(format!(
                        "missing or already-spent input {}:{}",
                        inp.previous.txid, inp.previous.vout
                    ))
                })?;
                if coin.coinbase && height < coin.height.saturating_add(params.coinbase_maturity) {
                    return Err(Error::InvalidTransaction(format!(
                        "immature coinbase input at height {height} (created at {}, maturity {})",
                        coin.height, params.coinbase_maturity
                    )));
                }
                tx.verify_input(in_idx, params.network, &coin.output)?;
                input_sum = input_sum
                    .checked_add(coin.output.value)
                    .ok_or(Error::Overflow)?;
                if created_in_block.remove(&inp.previous).is_none() {
                    spent_outpoints.push(inp.previous.clone());
                }
                spent_coins.push((inp.previous.clone(), coin));
            }
            let output_sum = tx.total_output_value()?;
            if output_sum > input_sum {
                return Err(Error::InvalidTransaction(
                    "transaction outputs exceed inputs".into(),
                ));
            }
            let fee = input_sum - output_sum;
            total_fees = total_fees.checked_add(fee).ok_or(Error::Overflow)?;

            let txid = tx.txid();
            for (vout, out) in tx.outputs.iter().enumerate() {
                let op = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                if utxos.contains_key(&op) {
                    return Err(Error::InvalidTransaction(format!(
                        "BIP-30 violation: duplicate unspent outpoint {}:{}",
                        op.txid, op.vout
                    )));
                }
                let coin = Coin {
                    output: out.clone(),
                    height,
                    coinbase: false,
                };
                utxos.insert(op.clone(), coin.clone());
                created_in_block.insert(op, coin);
            }
            tx_undos.push(TxUndo { spent_coins });
        }

        // Validate coinbase payout <= subsidy(height) + total_fees and enforce MAX_SUPPLY.
        let coinbase = &block.transactions[0];
        let coinbase_value = coinbase.total_output_value()?;
        let allowed_subsidy = params.subsidy(height);
        let max_reward = allowed_subsidy
            .checked_add(total_fees)
            .ok_or(Error::Overflow)?;
        if coinbase_value > max_reward {
            return Err(Error::InvalidBlock(format!(
                "coinbase value {coinbase_value} exceeds subsidy {allowed_subsidy} + fees {total_fees}"
            )));
        }
        let newly_minted = coinbase_value.saturating_sub(total_fees);
        let next_issued = total_issued
            .checked_add(newly_minted)
            .ok_or(Error::Overflow)?;
        if next_issued > params.max_supply {
            return Err(Error::InvalidBlock(format!(
                "cumulative supply {next_issued} exceeds max supply {}",
                params.max_supply
            )));
        }
        *total_issued = next_issued;

        let cb_txid = coinbase.txid();
        for (vout, out) in coinbase.outputs.iter().enumerate() {
            let op = OutPoint {
                txid: cb_txid,
                vout: vout as u32,
            };
            if utxos.contains_key(&op) {
                return Err(Error::InvalidBlock(format!(
                    "BIP-30 violation: duplicate coinbase outpoint {}:{}",
                    op.txid, op.vout
                )));
            }
            let coin = Coin {
                output: out.clone(),
                height,
                coinbase: true,
            };
            utxos.insert(op.clone(), coin.clone());
            created_in_block.insert(op, coin);
        }

        Ok(ConnectDelta {
            undo: BlockUndo { tx_undos },
            spent_outpoints,
            created_utxos: created_in_block.into_iter().collect(),
        })
    }

    /// Reverse a connected block using its `BlockUndo` record (used during chain reorganization).
    fn disconnect_block_from_state(
        block: &Block,
        undo: &BlockUndo,
        utxos: &mut UtxoSet,
        total_issued: &mut u64,
    ) -> Result<Vec<Transaction>> {
        let mut disconnected_txs = Vec::new();
        let mut total_fees = 0u64;

        let coinbase = &block.transactions[0];
        let cb_txid = coinbase.txid();
        let cb_value = coinbase.total_output_value()?;
        for vout in 0..coinbase.outputs.len() {
            utxos.remove(&OutPoint {
                txid: cb_txid,
                vout: vout as u32,
            });
        }

        for (tx, tx_undo) in block.transactions[1..]
            .iter()
            .zip(undo.tx_undos.iter())
            .rev()
        {
            let txid = tx.txid();
            for vout in 0..tx.outputs.len() {
                utxos.remove(&OutPoint {
                    txid,
                    vout: vout as u32,
                });
            }
            let mut input_sum = 0u64;
            for (op, coin) in &tx_undo.spent_coins {
                input_sum = input_sum.saturating_add(coin.output.value);
                utxos.insert(op.clone(), coin.clone());
            }
            let out_sum = tx.total_output_value()?;
            total_fees = total_fees.saturating_add(input_sum.saturating_sub(out_sum));
            disconnected_txs.push(tx.clone());
        }

        let newly_minted = cb_value.saturating_sub(total_fees);
        *total_issued = total_issued.saturating_sub(newly_minted);
        disconnected_txs.reverse();
        Ok(disconnected_txs)
    }

    /// Mark `root_invalid` and every descendant block/header in the block tree as permanently invalid,
    /// pruning them from memory and `redb` (matching Bitcoin Core's `InvalidBlockFound` + `BLOCK_FAILED_CHILD`).
    fn invalidate_subtree(&mut self, root_invalid: Hash256) {
        let mut to_invalidate = Vec::new();
        let mut queue = VecDeque::from([root_invalid]);
        let mut visited = HashSet::from([root_invalid]);
        while let Some(cur) = queue.pop_front() {
            let work_opt = self.index.get(&cur).map(|e| e.chain_work);
            to_invalidate.push((cur, work_opt));
            let children: Vec<Hash256> = self
                .index
                .iter()
                .filter(|(h, e)| e.header.previous_hash == cur && !visited.contains(*h))
                .map(|(h, _)| *h)
                .collect();
            for child in children {
                visited.insert(child);
                queue.push_back(child);
            }
        }
        for &(h, _) in &to_invalidate {
            self.invalid_blocks.insert(h);
            self.blocks.remove(&h);
            self.index.remove(&h);
            self.undos.remove(&h);
            self.orphans.remove(&h);
            self.orphan_order.retain(|x| *x != h);
        }
        if let Some(store) = &self.store {
            let _ = store.mark_invalid_and_prune(&to_invalidate);
        }
    }

    /// Core single-block insertion without recursive orphan draining.
    fn add_block_inner(&mut self, block: Block, now: u64) -> Result<AddBlockOutcome> {
        let hash = block.hash();
        if self.blocks.contains_key(&hash) {
            return Ok(AddBlockOutcome::Duplicate);
        }
        if self.invalid_blocks.contains(&hash)
            || self.invalid_blocks.contains(&block.header.previous_hash)
        {
            self.invalidate_subtree(hash);
            return Err(Error::InvalidBlock(
                "block or ancestor previously marked invalid".into(),
            ));
        }

        // Orphan check: verify PoW, size bounds, tx count, and Merkle root BEFORE buffering.
        if !self.blocks.contains_key(&block.header.previous_hash) {
            check_proof_of_work(hash, block.header.bits, &self.params)?;
            if block.transactions.is_empty()
                || block.transactions.len() > self.params.max_block_txs
                || block.serialized_size() > self.params.max_block_size
            {
                return Err(Error::InvalidBlock(
                    "orphan block violates size or transaction count limits".into(),
                ));
            }
            block.verify_merkle_root()?;

            let missing_parent = block.header.previous_hash;
            if !self.orphans.contains_key(&hash) {
                while self.orphan_order.len() >= MAX_ORPHAN_BLOCKS {
                    if let Some(old) = self.orphan_order.pop_front() {
                        self.orphans.remove(&old);
                    }
                }
                self.orphan_order.push_back(hash);
                self.orphans.insert(hash, block);
            }
            return Ok(AddBlockOutcome::Orphan {
                hash,
                missing_parent,
            });
        }

        // Validate header & context-free block structure.
        let mut entry = self.validate_header(&block.header, now)?;
        entry.has_full_block = true;
        if let Err(e) = self.validate_block_structure(&block, entry.height) {
            self.invalidate_subtree(hash);
            return Err(e);
        }

        let current_tip = self.tip_hash();
        if block.header.previous_hash == current_tip {
            // Fast path: extends active chain directly.
            let mtp = self.median_time_past(current_tip);
            let mut candidate_utxos = self.utxos.clone();
            let mut candidate_issued = self.total_issued;
            let delta = match Self::connect_block_to_state(
                &self.params,
                &block,
                entry.height,
                mtp,
                &mut candidate_utxos,
                &mut candidate_issued,
            ) {
                Ok(d) => d,
                Err(e) => {
                    self.invalidate_subtree(hash);
                    return Err(e);
                }
            };

            if let Some(store) = &self.store {
                store.commit_extension(
                    &block,
                    &entry,
                    &delta.undo,
                    &delta.spent_outpoints,
                    &delta.created_utxos,
                    candidate_issued,
                    candidate_utxos.len(),
                )?;
            }

            self.utxos = candidate_utxos;
            self.total_issued = candidate_issued;
            self.undos.insert(hash, delta.undo);
            self.index.insert(hash, entry.clone());
            self.blocks.insert(hash, block);
            self.active_chain.push(hash);

            Ok(AddBlockOutcome::Extended {
                hash,
                height: entry.height,
                orphans_connected: 0,
            })
        } else {
            // Side branch: evaluate whether it beats active tip chainwork.
            let tip_work = self.tip_work();
            let old_tip_height = self.height();
            self.index.insert(hash, entry.clone());
            self.blocks.insert(hash, block.clone());

            if entry.chain_work > tip_work {
                match self.plan_reorg(hash) {
                    Ok(plan) => {
                        if let Some(store) = &self.store {
                            store.commit_reorg(
                                &block,
                                &entry,
                                plan.lca_height as u64,
                                old_tip_height,
                                &plan.new_branch,
                                &plan.new_undos,
                                &plan.utxo_removals,
                                &plan.utxo_insertions,
                                plan.candidate_issued,
                                plan.candidate_utxos.len(),
                            )?;
                        }
                        self.active_chain.truncate(plan.lca_height + 1);
                        self.active_chain
                            .extend(plan.new_branch.iter().map(|(_, h)| *h));
                        for (h, u) in plan.new_undos {
                            self.undos.insert(h, u);
                        }
                        self.utxos = plan.candidate_utxos;
                        self.total_issued = plan.candidate_issued;

                        Ok(AddBlockOutcome::Reorganized {
                            new_tip: hash,
                            new_height: entry.height,
                            reorg_depth: plan.reorg_depth,
                            disconnected_txs: plan.disconnected_txs,
                            orphans_connected: 0,
                        })
                    }
                    Err((failing_hash, err)) => {
                        // Invalidate and prune the EXACT invalid block and all its descendants!
                        self.invalidate_subtree(failing_hash.unwrap_or(hash));
                        Err(err)
                    }
                }
            } else {
                if let Some(store) = &self.store {
                    store.commit_side_branch(&block, &entry)?;
                }
                Ok(AddBlockOutcome::SideBranch {
                    hash,
                    height: entry.height,
                })
            }
        }
    }

    /// Submit a full block to the blockchain. Validates header, PoW, difficulty, timestamps,
    /// Merkle root, transactions, signatures, UTXOs, handles bounded orphans iteratively,
    /// commits atomically to `redb` (when attached), and performs cumulative-work chain
    /// reorganization automatically when a heavier valid fork arrives.
    pub fn add_block(&mut self, block: Block, now: u64) -> Result<AddBlockOutcome> {
        let hash = block.hash();
        let outcome = self.add_block_inner(block, now)?;
        let should_drain = matches!(
            outcome,
            AddBlockOutcome::Extended { .. }
                | AddBlockOutcome::SideBranch { .. }
                | AddBlockOutcome::Reorganized { .. }
        );
        if !should_drain {
            return Ok(outcome);
        }

        // Iteratively drain any buffered orphans unlocked by `hash`.
        let mut orphans_connected = 0usize;
        let mut final_reorg: Option<(Hash256, u64, u64, Vec<Transaction>)> = None;
        let mut queue = VecDeque::from([hash]);
        while let Some(parent) = queue.pop_front() {
            let children: Vec<Hash256> = self
                .orphans
                .iter()
                .filter(|(_, b)| b.header.previous_hash == parent)
                .map(|(h, _)| *h)
                .collect();
            for child_hash in children {
                if let Some(child_block) = self.orphans.remove(&child_hash) {
                    self.orphan_order.retain(|h| *h != child_hash);
                    match self.add_block_inner(child_block, now) {
                        Ok(AddBlockOutcome::Extended { .. })
                        | Ok(AddBlockOutcome::SideBranch { .. }) => {
                            orphans_connected += 1;
                            queue.push_back(child_hash);
                        }
                        Ok(AddBlockOutcome::Reorganized {
                            new_tip,
                            new_height,
                            reorg_depth,
                            disconnected_txs,
                            ..
                        }) => {
                            orphans_connected += 1;
                            final_reorg =
                                Some((new_tip, new_height, reorg_depth, disconnected_txs));
                            queue.push_back(child_hash);
                        }
                        Ok(_) | Err(_) => {}
                    }
                }
            }
        }

        if let Some((new_tip, new_height, reorg_depth, disconnected_txs)) = final_reorg {
            return Ok(AddBlockOutcome::Reorganized {
                new_tip,
                new_height,
                reorg_depth,
                disconnected_txs,
                orphans_connected,
            });
        }

        Ok(match outcome {
            AddBlockOutcome::Extended { hash, height, .. } => AddBlockOutcome::Extended {
                hash,
                height,
                orphans_connected,
            },
            AddBlockOutcome::Reorganized {
                new_tip,
                new_height,
                reorg_depth,
                disconnected_txs,
                ..
            } => AddBlockOutcome::Reorganized {
                new_tip,
                new_height,
                reorg_depth,
                disconnected_txs,
                orphans_connected,
            },
            other => other,
        })
    }

    /// Build and validate a candidate reorganization plan onto `new_tip` without mutating
    /// `self` until all blocks on the new branch are proven valid.
    /// On failure, returns `(Some(failing_block_hash), Error)` so the exact invalid subtree is pruned.
    fn plan_reorg(
        &self,
        new_tip: Hash256,
    ) -> std::result::Result<ReorgPlan, (Option<Hash256>, Error)> {
        let mut new_branch_hashes = Vec::new();
        let mut cursor = new_tip;
        let lca_height = loop {
            let entry = self.index.get(&cursor).ok_or_else(|| {
                (
                    Some(cursor),
                    Error::InvalidBlock("broken fork ancestry".into()),
                )
            })?;
            if self.active_chain.get(entry.height as usize) == Some(&cursor) {
                break entry.height as usize;
            }
            new_branch_hashes.push((entry.height, cursor));
            cursor = entry.header.previous_hash;
        };
        new_branch_hashes.reverse();

        let mut candidate_utxos = self.utxos.clone();
        let mut candidate_issued = self.total_issued;
        let mut disconnected_txs = Vec::new();

        let old_tail = &self.active_chain[(lca_height + 1)..];
        let reorg_depth = old_tail.len() as u64;
        for old_hash in old_tail.iter().rev() {
            let block = self.blocks.get(old_hash).ok_or_else(|| {
                (
                    None,
                    Error::InvalidBlock("missing active block during reorg".into()),
                )
            })?;
            let undo = self.undos.get(old_hash).ok_or_else(|| {
                (
                    None,
                    Error::InvalidBlock("missing undo record during reorg".into()),
                )
            })?;
            let mut txs = Self::disconnect_block_from_state(
                block,
                undo,
                &mut candidate_utxos,
                &mut candidate_issued,
            )
            .map_err(|e| (None, e))?;
            disconnected_txs.append(&mut txs);
        }

        let mut new_undos = Vec::with_capacity(new_branch_hashes.len());
        for &(height, bhash) in &new_branch_hashes {
            let block = self.blocks.get(&bhash).ok_or_else(|| {
                (
                    Some(bhash),
                    Error::InvalidBlock("missing fork block during reorg".into()),
                )
            })?;
            let entry = self.index.get(&bhash).ok_or_else(|| {
                (
                    Some(bhash),
                    Error::InvalidBlock("missing fork entry during reorg".into()),
                )
            })?;
            let mtp = self.median_time_past(entry.header.previous_hash);
            let delta = Self::connect_block_to_state(
                &self.params,
                block,
                height,
                mtp,
                &mut candidate_utxos,
                &mut candidate_issued,
            )
            .map_err(|e| (Some(bhash), e))?;
            new_undos.push((bhash, delta.undo));
        }

        // Compute exact UTXO diff between current `self.utxos` and `candidate_utxos` for atomic redb commit.
        let mut utxo_removals = Vec::new();
        for op in self.utxos.keys() {
            if !candidate_utxos.contains_key(op) {
                utxo_removals.push(op.clone());
            }
        }
        let mut utxo_insertions = Vec::new();
        for (op, coin) in &candidate_utxos {
            if self.utxos.get(op) != Some(coin) {
                utxo_insertions.push((op.clone(), coin.clone()));
            }
        }

        Ok(ReorgPlan {
            lca_height,
            reorg_depth,
            new_branch: new_branch_hashes,
            new_undos,
            disconnected_txs,
            candidate_utxos,
            candidate_issued,
            utxo_removals,
            utxo_insertions,
        })
    }

    /// Full consensus replay verification from Genesis to Tip on the active chain.
    pub fn validate_full_chain(&self) -> Result<()> {
        let mut replay = Blockchain::new(self.params.clone());
        if self.active_chain.is_empty() || self.active_chain[0] != replay.genesis_hash() {
            return Err(Error::InvalidBlock("genesis block mismatch".into()));
        }
        for hash in self.active_chain.iter().skip(1) {
            let block = self
                .blocks
                .get(hash)
                .ok_or_else(|| Error::InvalidBlock(format!("missing block {hash}")))?;
            replay.add_block(block.clone(), u64::MAX / 2)?;
        }
        if replay.utxos != self.utxos
            || replay.tip_hash() != self.tip_hash()
            || replay.total_issued != self.total_issued
        {
            return Err(Error::InvalidBlock(
                "replayed UTXO/issuance state diverges from active chain".into(),
            ));
        }
        Ok(())
    }

    /// Export blockchain to a legacy JSON file using crash-safe temp file + `fsync` + `rename`.
    /// Note: when backed by `redb` (`open_or_create`), state is already committed atomically on every block.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(store) = &self.store {
            if path == store.path() || resolve_db_path(path) == store.path() {
                // Already persisted transactionally in redb on each state mutation.
                return Ok(());
            }
        }
        self.save_legacy_json(path)
    }

    /// Explicitly write the legacy JSON snapshot format (used for compatibility exports and migration tests).
    pub fn save_legacy_json(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut blocks_to_save: Vec<Block> = self
            .active_chain
            .iter()
            .filter_map(|h| self.blocks.get(h).cloned())
            .collect();
        let active_set: HashSet<Hash256> = self.active_chain.iter().copied().collect();
        let mut side_entries: Vec<(&Hash256, u64)> = self
            .blocks
            .keys()
            .filter(|h| !active_set.contains(h))
            .filter_map(|h| self.index.get(h).map(|e| (h, e.height)))
            .collect();
        side_entries.sort_by_key(|(_, height)| *height);
        for (h, _) in side_entries {
            if let Some(b) = self.blocks.get(h) {
                blocks_to_save.push(b.clone());
            }
        }

        let persisted = PersistedChain {
            version: 2,
            network: self.params.network,
            blocks: blocks_to_save,
        };
        let bytes = serde_json::to_vec(&persisted)?;

        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("botcoin-chain"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Load a legacy JSON chain file and replay every block from Genesis through full consensus validation.
    pub fn load_legacy_json(path: impl AsRef<Path>, network: Network) -> Result<Self> {
        let path = path.as_ref();
        let raw = fs::read(path)?;
        let persisted: PersistedChain = serde_json::from_slice(&raw)?;
        if persisted.network != network {
            return Err(Error::NetworkMismatch(format!(
                "data file is for {}, but node started for {}",
                persisted.network, network
            )));
        }
        let mut chain = Self::for_network(network);
        if persisted.blocks.is_empty() {
            return Err(Error::InvalidBlock("persisted chain has no blocks".into()));
        }
        if persisted.blocks[0].hash() != chain.genesis_hash() {
            return Err(Error::InvalidBlock(
                "persisted genesis block does not match network genesis".into(),
            ));
        }
        for block in persisted.blocks.into_iter().skip(1) {
            chain.add_block(block, u64::MAX / 2)?;
        }
        Ok(chain)
    }

    /// Backward-compatible entry point that opens or migrates into `redb` storage.
    pub fn load_or_genesis(path: impl AsRef<Path>, network: Network) -> Result<Self> {
        Self::open_or_create(path, network)
    }
}
