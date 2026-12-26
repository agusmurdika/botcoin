#![no_main]
use botcoin_core::{Address, Network};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = Address::decode(s);
        let _ = Address::decode_for_network(s, Network::Mainnet);
        let _ = Address::decode_for_network(s, Network::Testnet);
        let _ = Address::decode_for_network(s, Network::Regtest);
    }
});
