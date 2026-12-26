# BotCoin Storage Format & Migration (`redb`)

## 1. Embedded Database Evaluation

BotCoin evaluated three Rust-compatible embedded storage engines before migrating away from single-file JSON snapshots:

| Engine | Language / Build | Transactions & Crash Safety | Memory Safety | License | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`redb` (Chosen)** | 100% pure Rust (zero C/C++ or clang) | ACID Copy-on-Write B-trees with two-phase `fsync` commit | 100% safe Rust API | MIT / Apache-2.0 | **Selected** |
| RocksDB (`rocksdb`) | C++ FFI + `clang`/`bindgen` | WriteBatch + WAL (fast writes, heavy C++ build) | Unsafe FFI boundary | Apache-2.0 / GPLv2 | Rejected (heavy C++ toolchain & dual license complexity) |
| LMDB (`heed`) | C FFI + `mmap` | ACID CoW B-tree (fast reads) | Unsafe `mmap` lifetime constraints + fixed max map size | OpenLDAP Public License | Rejected (`mmap` UB risks & fixed map size) |

`redb` provides atomic multi-table ACID transactions in pure Rust, eliminating C/C++ build dependencies and guaranteeing that block index, height index, UTXO set, chainwork index, undo records, and active tip metadata commit **all-or-nothing** on every block and reorganization.

## 2. Schema (`STORAGE_SCHEMA_VERSION = 1`)

Each node stores its database at `<data_dir>/chain.redb` (never share a database file between nodes).

| Table | Key | Value | Purpose |
| :--- | :--- | :--- | :--- |
| `meta` | `&str` | `&[u8]` | `schema_version`, `network`, `genesis_hash`, `tip_hash`, `tip_height`, `tip_chainwork`, `total_issued`, `utxo_count` |
| `blocks` | `[u8; 32]` (`block_hash`) | Serialized `Block` | Full block lookup by hash |
| `block_index` | `[u8; 32]` (`block_hash`) | Serialized `BlockIndexEntry` | Header, height, cumulative chainwork, full-block flag |
| `height_index` | `u64` (`height`) | `[u8; 32]` (`block_hash`) | Active canonical chain `height -> hash` |
| `chainwork_index` | `[u8; 64]` (`work_be_32 \|\| hash_32`) | `u64` (`height`) | Lexicographically ordered chainwork index (`O(log N)` heaviest tip lookup) |
| `utxos` | `[u8; 36]` (`txid_32 \|\| vout_be_4`) | Serialized `Coin` | Active UTXO set |
| `undo` | `[u8; 32]` (`block_hash`) | Serialized `BlockUndo` | Spent coins per block for atomic reorganization |
| `invalid_blocks` | `[u8; 32]` (`block_hash`) | `u8` | Persisted consensus-invalid block hashes |

## 3. Fast Startup & Crash Consistency

- **Atomic writes**: Extending the chain, storing side branches, reorganizing forks, and pruning invalid subtrees each execute inside a single `redb::WriteTransaction`. A sudden process kill or power loss leaves the database at the exact previous committed block.
- **Fast startup**: On restart, `Blockchain::open_or_create` verifies `schema_version`, `network`, `genesis_hash`, contiguous `height_index` (`0..=tip_height`), and `utxo_count`, then loads state directly from `redb` without re-verifying every historical Ed25519 signature from genesis.
- **Full replay verification**: Operators can run a complete genesis-to-tip cryptographic replay at any time via:
  ```bash
  botcoin-node --network testnet verify-chain --data ./node1-data
  ```

## 4. Safe Migration from Legacy JSON

Legacy JSON files (`.json`) can be migrated explicitly or automatically on first startup:

```bash
botcoin-node --network testnet migrate --from ./botcoin-testnet.json --to ./node1-data
```

Migration safety guarantees:
1. Creates a durable, `fsync`-ed timestamped backup (`<name>.backup.<unix_ts>.json`) **before** touching the target database.
2. Replays every block in the JSON file from Genesis with full PoW, Merkle, UTXO, and Ed25519 signature verification.
3. Writes verified state into a temporary `.redb.migrating.<pid>` file.
4. Re-opens the new `redb` database, runs full genesis-to-tip replay verification, and asserts exact 1-to-1 equality of `tip_hash`, `height`, `chain_work`, `total_issued`, and the entire `UtxoSet`.
5. Atomically renames the verified database into place. **Neither the original JSON file nor its backup is deleted.**
