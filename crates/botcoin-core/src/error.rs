use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid block: {0}")]
    InvalidBlock(String),

    #[error("invalid header: {0}")]
    InvalidHeader(String),

    #[error("invalid transaction: {0}")]
    InvalidTransaction(String),

    #[error("invalid address: {0}")]
    InvalidAddress(String),

    #[error("invalid network or magic mismatch: {0}")]
    NetworkMismatch(String),

    #[error("mempool rejected transaction: {0}")]
    Mempool(String),

    #[error("insufficient funds: need {needed}, available {available}")]
    InsufficientFunds { needed: u64, available: u64 },

    #[error("wallet error: {0}")]
    Wallet(String),

    #[error("invalid key or signature")]
    Signature,

    #[error("arithmetic overflow")]
    Overflow,

    #[error("database error: {0}")]
    Storage(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
