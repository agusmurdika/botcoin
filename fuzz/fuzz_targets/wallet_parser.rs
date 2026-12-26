#![no_main]

use botcoin_core::Wallet;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Must never panic or exhaust CPU/memory on malformed JSON, tampered KDF parameters,
    // invalid hex/nonces/ciphertexts, or mismatched wallet metadata.
    let _ = Wallet::from_json_bytes(data, None);
    let _ = Wallet::from_json_bytes(data, Some("fuzz-passphrase"));
});
