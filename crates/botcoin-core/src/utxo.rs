use crate::tx::{OutPoint, TxOutput};
use crate::uint256::Hash256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const UTXO_SET_HASH_DOMAIN: &[u8] = b"BotCoin-UtxoSet-v1";

/// An unspent transaction output tracked in the active UTXO set.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Coin {
    pub output: TxOutput,
    pub height: u64,
    pub coinbase: bool,
}

/// Active UTXO set indexed by `OutPoint`.
pub type UtxoSet = BTreeMap<OutPoint, Coin>;

/// Deterministic 256-bit cryptographic digest of the entire active UTXO set
/// (sorted canonically by `OutPoint`), used for cross-node consensus verification.
pub fn utxo_set_hash(utxos: &UtxoSet) -> Hash256 {
    let mut buf = Vec::with_capacity(UTXO_SET_HASH_DOMAIN.len() + 8 + utxos.len() * 128);
    buf.extend_from_slice(UTXO_SET_HASH_DOMAIN);
    buf.extend_from_slice(&(utxos.len() as u64).to_le_bytes());
    for (op, coin) in utxos {
        buf.extend_from_slice(op.txid.as_bytes());
        buf.extend_from_slice(&op.vout.to_le_bytes());
        buf.extend_from_slice(&coin.height.to_le_bytes());
        buf.push(u8::from(coin.coinbase));
        buf.extend_from_slice(&coin.output.value.to_le_bytes());
        let addr_bytes = coin.output.address.as_bytes();
        buf.extend_from_slice(&(addr_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(addr_bytes);
    }
    Hash256::sha256d(&buf)
}

/// Spent coins for a single non-coinbase transaction (needed to reverse a block during reorg).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxUndo {
    pub spent_coins: Vec<(OutPoint, Coin)>,
}

/// Undo record for a connected block (ordered identically to `block.transactions[1..]`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BlockUndo {
    pub tx_undos: Vec<TxUndo>,
}
