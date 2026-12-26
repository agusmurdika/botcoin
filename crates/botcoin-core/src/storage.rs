use crate::block::Block;
use crate::chain::BlockIndexEntry;
use crate::error::{Error, Result};
use crate::params::{ConsensusParams, Network};
use crate::tx::OutPoint;
use crate::uint256::{Hash256, U256};
use crate::utxo::{BlockUndo, Coin, UtxoSet};
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Current on-disk `redb` schema version.
pub const STORAGE_SCHEMA_VERSION: u32 = 1;

const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const BLOCKS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("blocks");
const BLOCK_INDEX_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("block_index");
const HEIGHT_INDEX_TABLE: TableDefinition<u64, &[u8; 32]> = TableDefinition::new("height_index");
/// Composite key `[chain_work_be_32 || block_hash_32] -> height` for ordered chainwork lookups.
const CHAINWORK_INDEX_TABLE: TableDefinition<&[u8; 64], u64> =
    TableDefinition::new("chainwork_index");
/// Composite key `[txid_32 || vout_be_4] -> serialized Coin`.
const UTXO_TABLE: TableDefinition<&[u8; 36], &[u8]> = TableDefinition::new("utxos");
const UNDO_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("undo");
const INVALID_BLOCKS_TABLE: TableDefinition<&[u8; 32], u8> = TableDefinition::new("invalid_blocks");

const META_SCHEMA_VERSION: &str = "schema_version";
const META_NETWORK: &str = "network";
const META_GENESIS_HASH: &str = "genesis_hash";
const META_TIP_HASH: &str = "tip_hash";
const META_TIP_HEIGHT: &str = "tip_height";
const META_TIP_CHAINWORK: &str = "tip_chainwork";
const META_TOTAL_ISSUED: &str = "total_issued";
const META_UTXO_COUNT: &str = "utxo_count";

fn storage_err<E: std::fmt::Display>(e: E) -> Error {
    Error::Storage(e.to_string())
}

fn encode_outpoint_key(op: &OutPoint) -> [u8; 36] {
    let mut key = [0u8; 36];
    key[..32].copy_from_slice(op.txid.as_bytes());
    key[32..36].copy_from_slice(&op.vout.to_be_bytes());
    key
}

fn decode_outpoint_key(key: &[u8; 36]) -> OutPoint {
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&key[..32]);
    let vout = u32::from_be_bytes(key[32..36].try_into().unwrap());
    OutPoint {
        txid: Hash256(txid),
        vout,
    }
}

fn encode_chainwork_key(work: U256, hash: Hash256) -> [u8; 64] {
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(&work.to_be_bytes());
    key[32..64].copy_from_slice(hash.as_bytes());
    key
}

/// Snapshot loaded directly from `redb` during fast startup (no genesis replay required).
#[derive(Clone, Debug)]
pub struct LoadedChainState {
    pub index: HashMap<Hash256, BlockIndexEntry>,
    pub blocks: HashMap<Hash256, Block>,
    pub active_chain: Vec<Hash256>,
    pub utxos: UtxoSet,
    pub undos: HashMap<Hash256, BlockUndo>,
    pub invalid_blocks: HashSet<Hash256>,
    pub total_issued: u64,
}

/// Report returned after migrating a legacy JSON chain file to `redb`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MigrationReport {
    pub source_json: PathBuf,
    pub backup_json: PathBuf,
    pub target_db: PathBuf,
    pub network: Network,
    pub height: u64,
    pub tip_hash: Hash256,
    pub utxo_count: usize,
    pub total_issued: u64,
    pub verified_by_replay: bool,
}

/// ACID copy-on-write embedded blockchain database backed by pure-Rust `redb`.
#[derive(Clone)]
pub struct ChainStore {
    db: Arc<Database>,
    path: PathBuf,
}

impl std::fmt::Debug for ChainStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainStore")
            .field("path", &self.path)
            .finish()
    }
}

/// Resolve a user-supplied `--data` path into the target `redb` file path:
/// - `*.redb` -> used directly
/// - `*.json` -> `<stem>.redb` next to the legacy JSON file
/// - directory (or extensionless path) -> `<dir>/chain.redb`
pub fn resolve_db_path(path: impl AsRef<Path>) -> PathBuf {
    let p = path.as_ref();
    match p.extension().and_then(|e| e.to_str()) {
        Some("redb") => p.to_path_buf(),
        Some("json") => p.with_extension("redb"),
        _ => p.join("chain.redb"),
    }
}

impl ChainStore {
    /// Open or create a `redb` database at `db_path`.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        let db_path = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let db = Database::create(&db_path).map_err(storage_err)?;
        // Ensure all tables exist inside an initial write transaction.
        {
            let write_txn = db.begin_write().map_err(storage_err)?;
            {
                let _ = write_txn.open_table(META_TABLE).map_err(storage_err)?;
                let _ = write_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
                let _ = write_txn
                    .open_table(BLOCK_INDEX_TABLE)
                    .map_err(storage_err)?;
                let _ = write_txn
                    .open_table(HEIGHT_INDEX_TABLE)
                    .map_err(storage_err)?;
                let _ = write_txn
                    .open_table(CHAINWORK_INDEX_TABLE)
                    .map_err(storage_err)?;
                let _ = write_txn.open_table(UTXO_TABLE).map_err(storage_err)?;
                let _ = write_txn.open_table(UNDO_TABLE).map_err(storage_err)?;
                let _ = write_txn
                    .open_table(INVALID_BLOCKS_TABLE)
                    .map_err(storage_err)?;
            }
            write_txn.commit().map_err(storage_err)?;
        }
        Ok(Self {
            db: Arc::new(db),
            path: db_path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return real on-disk database file size in bytes.
    pub fn db_size_bytes(&self) -> u64 {
        fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0)
    }

    /// Returns `true` if the database has already been initialized with genesis metadata.
    pub fn is_initialized(&self) -> Result<bool> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let meta = read_txn.open_table(META_TABLE).map_err(storage_err)?;
        Ok(meta.get(META_GENESIS_HASH).map_err(storage_err)?.is_some())
    }

    /// Persist a complete in-memory blockchain state atomically into `redb` (used for genesis
    /// bootstrap and JSON-to-`redb` migration).
    #[allow(clippy::too_many_arguments)]
    pub fn write_full_state(
        &self,
        params: &ConsensusParams,
        index: &HashMap<Hash256, BlockIndexEntry>,
        blocks: &HashMap<Hash256, Block>,
        active_chain: &[Hash256],
        utxos: &UtxoSet,
        undos: &HashMap<Hash256, BlockUndo>,
        invalid_blocks: &HashSet<Hash256>,
        total_issued: u64,
    ) -> Result<()> {
        let tip_hash = *active_chain
            .last()
            .ok_or_else(|| Error::Storage("active chain cannot be empty".into()))?;
        let tip_entry = index
            .get(&tip_hash)
            .ok_or_else(|| Error::Storage("missing tip entry".into()))?;

        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut meta = write_txn.open_table(META_TABLE).map_err(storage_err)?;
            let mut blocks_tbl = write_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
            let mut index_tbl = write_txn
                .open_table(BLOCK_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut height_tbl = write_txn
                .open_table(HEIGHT_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut work_tbl = write_txn
                .open_table(CHAINWORK_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut utxo_tbl = write_txn.open_table(UTXO_TABLE).map_err(storage_err)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE).map_err(storage_err)?;
            let mut invalid_tbl = write_txn
                .open_table(INVALID_BLOCKS_TABLE)
                .map_err(storage_err)?;

            meta.insert(
                META_SCHEMA_VERSION,
                STORAGE_SCHEMA_VERSION.to_le_bytes().as_slice(),
            )
            .map_err(storage_err)?;
            meta.insert(META_NETWORK, params.network.as_str().as_bytes())
                .map_err(storage_err)?;
            meta.insert(META_GENESIS_HASH, active_chain[0].as_bytes().as_slice())
                .map_err(storage_err)?;
            meta.insert(META_TIP_HASH, tip_hash.as_bytes().as_slice())
                .map_err(storage_err)?;
            meta.insert(META_TIP_HEIGHT, tip_entry.height.to_le_bytes().as_slice())
                .map_err(storage_err)?;
            meta.insert(
                META_TIP_CHAINWORK,
                tip_entry.chain_work.to_be_bytes().as_slice(),
            )
            .map_err(storage_err)?;
            meta.insert(META_TOTAL_ISSUED, total_issued.to_le_bytes().as_slice())
                .map_err(storage_err)?;
            meta.insert(
                META_UTXO_COUNT,
                (utxos.len() as u64).to_le_bytes().as_slice(),
            )
            .map_err(storage_err)?;

            for (hash, entry) in index {
                let bytes = serde_json::to_vec(entry)?;
                index_tbl
                    .insert(hash.as_bytes(), bytes.as_slice())
                    .map_err(storage_err)?;
                let cw_key = encode_chainwork_key(entry.chain_work, *hash);
                work_tbl
                    .insert(&cw_key, entry.height)
                    .map_err(storage_err)?;
            }
            for (hash, block) in blocks {
                let bytes = serde_json::to_vec(block)?;
                blocks_tbl
                    .insert(hash.as_bytes(), bytes.as_slice())
                    .map_err(storage_err)?;
            }
            for (h, hash) in active_chain.iter().enumerate() {
                height_tbl
                    .insert(h as u64, hash.as_bytes())
                    .map_err(storage_err)?;
            }
            for (op, coin) in utxos {
                let key = encode_outpoint_key(op);
                let val = serde_json::to_vec(coin)?;
                utxo_tbl.insert(&key, val.as_slice()).map_err(storage_err)?;
            }
            for (hash, undo) in undos {
                let val = serde_json::to_vec(undo)?;
                undo_tbl
                    .insert(hash.as_bytes(), val.as_slice())
                    .map_err(storage_err)?;
            }
            for hash in invalid_blocks {
                invalid_tbl
                    .insert(hash.as_bytes(), 1u8)
                    .map_err(storage_err)?;
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Atomically commit a block extending the active chain tip.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_extension(
        &self,
        block: &Block,
        entry: &BlockIndexEntry,
        undo: &BlockUndo,
        spent_outpoints: &[OutPoint],
        created_utxos: &[(OutPoint, Coin)],
        total_issued: u64,
        utxo_count: usize,
    ) -> Result<()> {
        let block_bytes = serde_json::to_vec(block)?;
        let entry_bytes = serde_json::to_vec(entry)?;
        let undo_bytes = serde_json::to_vec(undo)?;
        let cw_key = encode_chainwork_key(entry.chain_work, entry.hash);

        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut meta = write_txn.open_table(META_TABLE).map_err(storage_err)?;
            let mut blocks_tbl = write_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
            let mut index_tbl = write_txn
                .open_table(BLOCK_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut height_tbl = write_txn
                .open_table(HEIGHT_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut work_tbl = write_txn
                .open_table(CHAINWORK_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut utxo_tbl = write_txn.open_table(UTXO_TABLE).map_err(storage_err)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE).map_err(storage_err)?;

            blocks_tbl
                .insert(entry.hash.as_bytes(), block_bytes.as_slice())
                .map_err(storage_err)?;
            index_tbl
                .insert(entry.hash.as_bytes(), entry_bytes.as_slice())
                .map_err(storage_err)?;
            work_tbl
                .insert(&cw_key, entry.height)
                .map_err(storage_err)?;
            height_tbl
                .insert(entry.height, entry.hash.as_bytes())
                .map_err(storage_err)?;
            undo_tbl
                .insert(entry.hash.as_bytes(), undo_bytes.as_slice())
                .map_err(storage_err)?;

            for op in spent_outpoints {
                let key = encode_outpoint_key(op);
                utxo_tbl.remove(&key).map_err(storage_err)?;
            }
            for (op, coin) in created_utxos {
                let key = encode_outpoint_key(op);
                let val = serde_json::to_vec(coin)?;
                utxo_tbl.insert(&key, val.as_slice()).map_err(storage_err)?;
            }

            meta.insert(META_TIP_HASH, entry.hash.as_bytes().as_slice())
                .map_err(storage_err)?;
            meta.insert(META_TIP_HEIGHT, entry.height.to_le_bytes().as_slice())
                .map_err(storage_err)?;
            meta.insert(
                META_TIP_CHAINWORK,
                entry.chain_work.to_be_bytes().as_slice(),
            )
            .map_err(storage_err)?;
            meta.insert(META_TOTAL_ISSUED, total_issued.to_le_bytes().as_slice())
                .map_err(storage_err)?;
            meta.insert(
                META_UTXO_COUNT,
                (utxo_count as u64).to_le_bytes().as_slice(),
            )
            .map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Atomically store a valid side-branch block (without changing active chain tip or UTXOs).
    pub fn commit_side_branch(&self, block: &Block, entry: &BlockIndexEntry) -> Result<()> {
        let block_bytes = serde_json::to_vec(block)?;
        let entry_bytes = serde_json::to_vec(entry)?;
        let cw_key = encode_chainwork_key(entry.chain_work, entry.hash);

        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut blocks_tbl = write_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
            let mut index_tbl = write_txn
                .open_table(BLOCK_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut work_tbl = write_txn
                .open_table(CHAINWORK_INDEX_TABLE)
                .map_err(storage_err)?;

            blocks_tbl
                .insert(entry.hash.as_bytes(), block_bytes.as_slice())
                .map_err(storage_err)?;
            index_tbl
                .insert(entry.hash.as_bytes(), entry_bytes.as_slice())
                .map_err(storage_err)?;
            work_tbl
                .insert(&cw_key, entry.height)
                .map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Atomically commit a validated standalone header into the block index & chainwork index.
    pub fn commit_header(&self, entry: &BlockIndexEntry) -> Result<()> {
        let entry_bytes = serde_json::to_vec(entry)?;
        let cw_key = encode_chainwork_key(entry.chain_work, entry.hash);

        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut index_tbl = write_txn
                .open_table(BLOCK_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut work_tbl = write_txn
                .open_table(CHAINWORK_INDEX_TABLE)
                .map_err(storage_err)?;
            index_tbl
                .insert(entry.hash.as_bytes(), entry_bytes.as_slice())
                .map_err(storage_err)?;
            work_tbl
                .insert(&cw_key, entry.height)
                .map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Atomically commit a chain reorganization across all tables in a single ACID transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_reorg(
        &self,
        trigger_block: &Block,
        trigger_entry: &BlockIndexEntry,
        lca_height: u64,
        old_tip_height: u64,
        new_branch: &[(u64, Hash256)],
        new_undos: &[(Hash256, BlockUndo)],
        utxo_removals: &[OutPoint],
        utxo_insertions: &[(OutPoint, Coin)],
        total_issued: u64,
        utxo_count: usize,
    ) -> Result<()> {
        let block_bytes = serde_json::to_vec(trigger_block)?;
        let entry_bytes = serde_json::to_vec(trigger_entry)?;
        let cw_key = encode_chainwork_key(trigger_entry.chain_work, trigger_entry.hash);

        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut meta = write_txn.open_table(META_TABLE).map_err(storage_err)?;
            let mut blocks_tbl = write_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
            let mut index_tbl = write_txn
                .open_table(BLOCK_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut height_tbl = write_txn
                .open_table(HEIGHT_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut work_tbl = write_txn
                .open_table(CHAINWORK_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut utxo_tbl = write_txn.open_table(UTXO_TABLE).map_err(storage_err)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE).map_err(storage_err)?;

            blocks_tbl
                .insert(trigger_entry.hash.as_bytes(), block_bytes.as_slice())
                .map_err(storage_err)?;
            index_tbl
                .insert(trigger_entry.hash.as_bytes(), entry_bytes.as_slice())
                .map_err(storage_err)?;
            work_tbl
                .insert(&cw_key, trigger_entry.height)
                .map_err(storage_err)?;

            // Remove stale active heights above the new tip if the new heavier branch is shorter.
            let new_tip_height = trigger_entry.height;
            if old_tip_height > new_tip_height {
                for h in (new_tip_height + 1)..=old_tip_height {
                    height_tbl.remove(h).map_err(storage_err)?;
                }
            }
            for &(h, hash) in new_branch {
                debug_assert!(h > lca_height);
                height_tbl.insert(h, hash.as_bytes()).map_err(storage_err)?;
            }

            for (hash, undo) in new_undos {
                let bytes = serde_json::to_vec(undo)?;
                undo_tbl
                    .insert(hash.as_bytes(), bytes.as_slice())
                    .map_err(storage_err)?;
            }

            for op in utxo_removals {
                let key = encode_outpoint_key(op);
                utxo_tbl.remove(&key).map_err(storage_err)?;
            }
            for (op, coin) in utxo_insertions {
                let key = encode_outpoint_key(op);
                let val = serde_json::to_vec(coin)?;
                utxo_tbl.insert(&key, val.as_slice()).map_err(storage_err)?;
            }

            meta.insert(META_TIP_HASH, trigger_entry.hash.as_bytes().as_slice())
                .map_err(storage_err)?;
            meta.insert(
                META_TIP_HEIGHT,
                trigger_entry.height.to_le_bytes().as_slice(),
            )
            .map_err(storage_err)?;
            meta.insert(
                META_TIP_CHAINWORK,
                trigger_entry.chain_work.to_be_bytes().as_slice(),
            )
            .map_err(storage_err)?;
            meta.insert(META_TOTAL_ISSUED, total_issued.to_le_bytes().as_slice())
                .map_err(storage_err)?;
            meta.insert(
                META_UTXO_COUNT,
                (utxo_count as u64).to_le_bytes().as_slice(),
            )
            .map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Atomically mark invalid blocks (and their descendants) and prune them from block/index tables.
    pub fn mark_invalid_and_prune(
        &self,
        invalid_entries: &[(Hash256, Option<U256>)],
    ) -> Result<()> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut blocks_tbl = write_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
            let mut index_tbl = write_txn
                .open_table(BLOCK_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut work_tbl = write_txn
                .open_table(CHAINWORK_INDEX_TABLE)
                .map_err(storage_err)?;
            let mut undo_tbl = write_txn.open_table(UNDO_TABLE).map_err(storage_err)?;
            let mut invalid_tbl = write_txn
                .open_table(INVALID_BLOCKS_TABLE)
                .map_err(storage_err)?;

            for &(hash, work_opt) in invalid_entries {
                invalid_tbl
                    .insert(hash.as_bytes(), 1u8)
                    .map_err(storage_err)?;
                blocks_tbl.remove(hash.as_bytes()).map_err(storage_err)?;
                index_tbl.remove(hash.as_bytes()).map_err(storage_err)?;
                undo_tbl.remove(hash.as_bytes()).map_err(storage_err)?;
                if let Some(work) = work_opt {
                    let cw_key = encode_chainwork_key(work, hash);
                    work_tbl.remove(&cw_key).map_err(storage_err)?;
                }
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    /// Fast startup load directly from `redb`, verifying schema version, network identity,
    /// genesis hash, active chain continuity, and UTXO count integrity without re-verifying
    /// every historical transaction signature from genesis.
    pub fn load_fast(&self, params: &ConsensusParams) -> Result<LoadedChainState> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let meta = read_txn.open_table(META_TABLE).map_err(storage_err)?;
        let blocks_tbl = read_txn.open_table(BLOCKS_TABLE).map_err(storage_err)?;
        let index_tbl = read_txn
            .open_table(BLOCK_INDEX_TABLE)
            .map_err(storage_err)?;
        let height_tbl = read_txn
            .open_table(HEIGHT_INDEX_TABLE)
            .map_err(storage_err)?;
        let utxo_tbl = read_txn.open_table(UTXO_TABLE).map_err(storage_err)?;
        let undo_tbl = read_txn.open_table(UNDO_TABLE).map_err(storage_err)?;
        let invalid_tbl = read_txn
            .open_table(INVALID_BLOCKS_TABLE)
            .map_err(storage_err)?;

        // 1. Verify schema version, network, and genesis hash.
        let version_bytes = meta
            .get(META_SCHEMA_VERSION)
            .map_err(storage_err)?
            .ok_or_else(|| Error::Storage("missing schema_version in database".into()))?;
        let schema_version = u32::from_le_bytes(
            version_bytes
                .value()
                .try_into()
                .map_err(|_| Error::Storage("corrupt schema_version".into()))?,
        );
        if schema_version != STORAGE_SCHEMA_VERSION {
            return Err(Error::Storage(format!(
                "unsupported database schema version {schema_version} (expected {STORAGE_SCHEMA_VERSION})"
            )));
        }

        let net_bytes = meta
            .get(META_NETWORK)
            .map_err(storage_err)?
            .ok_or_else(|| Error::Storage("missing network metadata".into()))?;
        let stored_net = std::str::from_utf8(net_bytes.value())
            .map_err(|_| Error::Storage("invalid UTF-8 in network metadata".into()))?;
        if stored_net != params.network.as_str() {
            return Err(Error::NetworkMismatch(format!(
                "database belongs to '{stored_net}', but node started for '{}'",
                params.network.as_str()
            )));
        }

        let gen_bytes = meta
            .get(META_GENESIS_HASH)
            .map_err(storage_err)?
            .ok_or_else(|| Error::Storage("missing genesis_hash metadata".into()))?;
        let stored_genesis = Hash256(
            gen_bytes
                .value()
                .try_into()
                .map_err(|_| Error::Storage("corrupt genesis_hash".into()))?,
        );
        if stored_genesis != params.genesis_hash {
            return Err(Error::InvalidBlock(format!(
                "database genesis {stored_genesis} does not match network genesis {}",
                params.genesis_hash
            )));
        }

        let tip_hash = Hash256(
            meta.get(META_TIP_HASH)
                .map_err(storage_err)?
                .ok_or_else(|| Error::Storage("missing tip_hash".into()))?
                .value()
                .try_into()
                .map_err(|_| Error::Storage("corrupt tip_hash".into()))?,
        );
        let tip_height = u64::from_le_bytes(
            meta.get(META_TIP_HEIGHT)
                .map_err(storage_err)?
                .ok_or_else(|| Error::Storage("missing tip_height".into()))?
                .value()
                .try_into()
                .map_err(|_| Error::Storage("corrupt tip_height".into()))?,
        );
        let total_issued = u64::from_le_bytes(
            meta.get(META_TOTAL_ISSUED)
                .map_err(storage_err)?
                .ok_or_else(|| Error::Storage("missing total_issued".into()))?
                .value()
                .try_into()
                .map_err(|_| Error::Storage("corrupt total_issued".into()))?,
        );
        let expected_utxo_count = u64::from_le_bytes(
            meta.get(META_UTXO_COUNT)
                .map_err(storage_err)?
                .ok_or_else(|| Error::Storage("missing utxo_count".into()))?
                .value()
                .try_into()
                .map_err(|_| Error::Storage("corrupt utxo_count".into()))?,
        );

        // 2. Load active chain by contiguous height `0..=tip_height`.
        let mut active_chain = Vec::with_capacity((tip_height + 1) as usize);
        for h in 0..=tip_height {
            let hash_guard = height_tbl
                .get(h)
                .map_err(storage_err)?
                .ok_or_else(|| Error::Storage(format!("missing active chain height {h}")))?;
            active_chain.push(Hash256(*hash_guard.value()));
        }
        if active_chain.first() != Some(&params.genesis_hash)
            || active_chain.last() != Some(&tip_hash)
        {
            return Err(Error::Storage(
                "active height index does not match genesis/tip metadata".into(),
            ));
        }

        // 3. Load block index, blocks, UTXOs, undo data, and invalid block hashes.
        let mut index = HashMap::new();
        for item in index_tbl.iter().map_err(storage_err)? {
            let (k, v) = item.map_err(storage_err)?;
            let entry: BlockIndexEntry = serde_json::from_slice(v.value())?;
            index.insert(Hash256(*k.value()), entry);
        }

        let mut blocks = HashMap::new();
        for item in blocks_tbl.iter().map_err(storage_err)? {
            let (k, v) = item.map_err(storage_err)?;
            let block: Block = serde_json::from_slice(v.value())?;
            blocks.insert(Hash256(*k.value()), block);
        }

        let mut utxos = UtxoSet::new();
        for item in utxo_tbl.iter().map_err(storage_err)? {
            let (k, v) = item.map_err(storage_err)?;
            let op = decode_outpoint_key(k.value());
            let coin: Coin = serde_json::from_slice(v.value())?;
            utxos.insert(op, coin);
        }
        if utxos.len() as u64 != expected_utxo_count {
            return Err(Error::Storage(format!(
                "UTXO count mismatch: table has {}, metadata expected {}",
                utxos.len(),
                expected_utxo_count
            )));
        }

        let mut undos = HashMap::new();
        for item in undo_tbl.iter().map_err(storage_err)? {
            let (k, v) = item.map_err(storage_err)?;
            let undo: BlockUndo = serde_json::from_slice(v.value())?;
            undos.insert(Hash256(*k.value()), undo);
        }

        let mut invalid_blocks = HashSet::new();
        for item in invalid_tbl.iter().map_err(storage_err)? {
            let (k, _) = item.map_err(storage_err)?;
            invalid_blocks.insert(Hash256(*k.value()));
        }

        // Verify every active block exists in `blocks` & `index`.
        for h in &active_chain {
            if !blocks.contains_key(h) || !index.contains_key(h) {
                return Err(Error::Storage(format!(
                    "active block {h} missing from blocks/index table"
                )));
            }
        }

        Ok(LoadedChainState {
            index,
            blocks,
            active_chain,
            utxos,
            undos,
            invalid_blocks,
            total_issued,
        })
    }

    /// Query highest cumulative chainwork entry directly from the `CHAINWORK_INDEX_TABLE`.
    pub fn best_chainwork_entry(&self) -> Result<Option<(U256, Hash256, u64)>> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let work_tbl = read_txn
            .open_table(CHAINWORK_INDEX_TABLE)
            .map_err(storage_err)?;
        let Some(entry) = work_tbl.last().map_err(storage_err)? else {
            return Ok(None);
        };
        let (k, v) = entry;
        let raw = k.value();
        let mut work_bytes = [0u8; 32];
        let mut hash_bytes = [0u8; 32];
        work_bytes.copy_from_slice(&raw[..32]);
        hash_bytes.copy_from_slice(&raw[32..64]);
        Ok(Some((
            U256::from_be_bytes(work_bytes),
            Hash256(hash_bytes),
            v.value(),
        )))
    }

    /// Return the exact UTXO count directly from `UTXO_TABLE`.
    pub fn utxo_table_len(&self) -> Result<u64> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let utxo_tbl = read_txn.open_table(UTXO_TABLE).map_err(storage_err)?;
        utxo_tbl.len().map_err(storage_err)
    }
}

/// Create a durable, fsynced timestamped backup copy of `source_json` next to the original file.
pub fn backup_legacy_json(source_json: impl AsRef<Path>) -> Result<PathBuf> {
    let src = source_json.as_ref();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let stem = src
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("botcoin-chain");
    let backup_path = src.with_file_name(format!("{stem}.backup.{ts}.json"));
    fs::copy(src, &backup_path)?;
    // Explicitly fsync backup file before touching anything else.
    let f = OpenOptions::new().read(true).open(&backup_path)?;
    f.sync_all()?;
    Ok(backup_path)
}
