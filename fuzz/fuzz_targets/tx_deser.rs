#![no_main]
use botcoin_core::{ConsensusParams, Network, Transaction};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    if let Ok(tx) = serde_json::from_slice::<Transaction>(data) {
        let params = ConsensusParams::for_network(Network::Testnet);
        let _ = tx.validate_structure(&params);
        let _ = tx.txid();
        let _ = tx.wtxid();
        let _ = tx.serialized_size();
    }
});
