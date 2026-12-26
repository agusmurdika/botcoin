#![no_main]
use botcoin_core::{Block, Blockchain, Network};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > 2 * 1024 * 1024 {
        return;
    }
    if let Ok(block) = serde_json::from_slice::<Block>(data) {
        let mut chain = Blockchain::for_network(Network::Regtest);
        let _ = block.hash();
        let _ = block.serialized_size();
        let _ = block.verify_merkle_root();
        let _ = chain.add_block(block, 1_800_000_000);
    }
});
