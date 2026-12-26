#![no_main]
use botcoin_core::Network;
use botcoin_node::protocol::decode_frame_slice;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = decode_frame_slice(Network::Mainnet.magic(), data);
    let _ = decode_frame_slice(Network::Testnet.magic(), data);
    let _ = decode_frame_slice(Network::Regtest.magic(), data);
});
