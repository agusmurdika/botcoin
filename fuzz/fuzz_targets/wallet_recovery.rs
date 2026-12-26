#![no_main]
use botcoin_core::{Network, Wallet};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = Wallet::from_mnemonic(Network::Mainnet, s);
        let _ = Wallet::from_mnemonic(Network::Testnet, s);
    }
});
