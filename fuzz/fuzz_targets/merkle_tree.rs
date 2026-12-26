#![no_main]
use botcoin_core::{
    compute_merkle_root, Address, Hash256, Network, OutPoint, Transaction, TxInput, TxOutput,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Build up to 64 transactions from fuzzer bytes to exercise arbitrary tree shapes.
    let count = (data.first().copied().unwrap_or(0) as usize) % 64;
    let addr = Address::from_pubkey_hash(Network::Regtest, [0x11; 20]).encode();
    let mut txs = Vec::with_capacity(count);
    for i in 0..count {
        let mut seed = [0u8; 32];
        let start = 1 + (i * 4) % data.len().max(1);
        for (j, b) in data.iter().cycle().skip(start).take(32).enumerate() {
            seed[j] = *b;
        }
        txs.push(Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous: OutPoint {
                    txid: Hash256(seed),
                    vout: i as u32,
                },
                sig_alg: botcoin_core::SignatureAlgorithm::Ed25519,
                public_key: String::new(),
                signature: String::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                value: 1_000,
                address: addr.clone(),
            }],
            locktime: 0,
            coinbase_height: None,
            coinbase_data: Vec::new(),
        });
    }
    let _ = compute_merkle_root(&txs);
});
