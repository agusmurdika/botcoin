//! BotCoin Core: Post-Quantum-Ready consensus engine, NIST FIPS 204 ML-DSA-65,
//! NIST FIPS 203 ML-KEM-768, SHA-256d Proof of Work, difficulty adjustment,
//! UTXO model, block tree & reorganization, ACID `redb` storage & migration, mempool,
//! CPU miner, Bech32m v1/v2 addresses, and local deterministic PQ Wallet v2.

pub mod address;
pub mod block;
pub mod chain;
pub mod error;
pub mod mempool;
pub mod miner;
pub mod params;
pub mod pq;
pub mod storage;
pub mod tx;
pub mod uint256;
pub mod utxo;
pub mod wallet;

pub use address::{
    pq_pubkey_commitment, pubkey_to_hash, Address, AddressCommitment, PqPubKeyCommitment,
    PubKeyHash, ADDRESS_VERSION_V1, ADDRESS_VERSION_V2,
};
pub use block::{
    calculate_next_work_required, check_proof_of_work, compute_merkle_root, get_next_work_required,
    Block, BlockHeader, BLOCK_HEADER_BYTES,
};
pub use chain::{AddBlockOutcome, BlockIndexEntry, Blockchain, MAX_ORPHAN_BLOCKS};
pub use error::{Error, Result};
pub use mempool::{Mempool, MempoolEntry, DEFAULT_MAX_MEMPOOL_BYTES, DEFAULT_MAX_MEMPOOL_TXS};
pub use miner::{build_block_template, mine_block_template, mine_header, MinedBlock};
pub use params::{
    ConsensusParams, Network, COIN, DIFFICULTY_INTERVAL, DUST_LIMIT, HALVING_INTERVAL,
    INITIAL_REWARD, MAX_BLOCK_PQ_SIGOPS, MAX_BLOCK_SIZE, MAX_BLOCK_TXS, MAX_FUTURE_BLOCK_TIME,
    MAX_SUPPLY, MAX_TIMEWARP_SECS, MAX_TX_SIZE, TARGET_BLOCK_SECS,
};
pub use pq::{
    ml_dsa_65_sign_expanded_deterministic, ml_dsa_65_verify, ml_kem_768_decapsulate_expanded,
    ml_kem_768_encapsulate, ml_kem_768_encapsulate_deterministic, tx_signing_context,
    MlDsa65Keypair, MlKem768Keypair, SignatureAlgorithm, ML_DSA_65_PK_LEN, ML_DSA_65_SEED_LEN,
    ML_DSA_65_SIG_LEN, ML_DSA_65_SK_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_DK_LEN, ML_KEM_768_EK_LEN,
    ML_KEM_768_SEED_LEN, ML_KEM_768_SS_LEN,
};
pub use storage::{
    backup_legacy_json, resolve_db_path, ChainStore, LoadedChainState, MigrationReport,
    STORAGE_SCHEMA_VERSION,
};
pub use tx::{
    OutPoint, Transaction, TxInput, TxOutput, LOCKTIME_THRESHOLD, MAX_COINBASE_DATA_LEN,
    MAX_TX_INPUTS, MAX_TX_OUTPUTS, TX_VERSION_LEGACY, TX_VERSION_PQ,
};
pub use uint256::{hex_hash, sha256d, Hash256, U256};
pub use utxo::{utxo_set_hash, BlockUndo, Coin, TxUndo, UtxoSet};
pub use wallet::{
    Wallet, WalletFile, MAX_PBKDF2_ITERATIONS, MIN_PBKDF2_ITERATIONS, WALLET_FILE_VERSION_LEGACY,
    WALLET_FILE_VERSION_PQ_V2, WALLET_FORMAT_PQ_V2,
};
