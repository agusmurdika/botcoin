use botcoin_core::{
    calculate_next_work_required, check_proof_of_work, compute_merkle_root, Address, Block,
    Blockchain, ConsensusParams, Hash256, Network, OutPoint, Transaction, TxInput, TxOutput,
    Wallet, U256,
};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Fuzz target 1: arbitrary bytes into Transaction deserialization & structural validation.
    #[test]
    fn fuzz_tx_deserialization_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        let params = ConsensusParams::for_network(Network::Testnet);
        if let Ok(tx) = serde_json::from_slice::<Transaction>(&bytes) {
            let _ = tx.validate_structure(&params);
            let _ = tx.txid();
            let _ = tx.wtxid();
            let _ = tx.serialized_size();
        }
    }

    /// Fuzz target 2: arbitrary bytes into Block deserialization & chain validation.
    #[test]
    fn fuzz_block_deserialization_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        if let Ok(block) = serde_json::from_slice::<Block>(&bytes) {
            let mut chain = Blockchain::for_network(Network::Regtest);
            let _ = block.hash();
            let _ = block.serialized_size();
            let _ = block.verify_merkle_root();
            let _ = chain.add_block(block, 1_800_000_000);
        }
    }

    /// Fuzz target 4: compact target `nBits` decoding, re-encoding, block work, and difficulty retargeting.
    #[test]
    fn fuzz_compact_target_and_retarget_invariants(
        bits in any::<u32>(),
        t1 in any::<u64>(),
        t2 in any::<u64>(),
        hash_bytes in any::<[u8; 32]>(),
    ) {
        let params = ConsensusParams::for_network(Network::Testnet);
        let (target, neg, ovf) = U256::from_compact(bits);
        let work = U256::block_work(bits);

        if neg || ovf || target.is_zero() {
            prop_assert_eq!(work, U256::ZERO);
            prop_assert!(check_proof_of_work(Hash256(hash_bytes), bits, &params).is_err());
        } else {
            prop_assert!(work > U256::ZERO);
            let reencoded = target.to_compact();
            let (rt, rneg, rovf) = U256::from_compact(reencoded);
            prop_assert!(!rneg && !rovf);
            prop_assert_eq!(rt, target);
        }

        // Retarget must never panic and must always produce a target <= pow_limit.
        let next_bits = calculate_next_work_required(t2, t1, bits, &params);
        let (next_t, next_neg, next_ovf) = U256::from_compact(next_bits);
        prop_assert!(!next_neg && !next_ovf);
        prop_assert!(next_t <= params.pow_limit());
    }

    /// Fuzz target 5: arbitrary strings into Bech32m address decoder + roundtrip property.
    #[test]
    fn fuzz_address_decode_never_panics(s in ".*") {
        let _ = Address::decode(&s);
        let _ = Address::decode_for_network(&s, Network::Mainnet);
        let _ = Address::decode_for_network(&s, Network::Testnet);
        let _ = Address::decode_for_network(&s, Network::Regtest);
    }

    #[test]
    fn prop_address_roundtrip_and_network_isolation(
        pubkey in any::<[u8; 32]>(),
        net_idx in 0u8..3u8,
    ) {
        let net = match net_idx {
            0 => Network::Mainnet,
            1 => Network::Testnet,
            _ => Network::Regtest,
        };
        let addr = Address::from_pubkey(net, &pubkey);
        let encoded = addr.encode();
        let decoded = Address::decode_for_network(&encoded, net).unwrap();
        prop_assert_eq!(decoded, addr);

        let other = match net {
            Network::Mainnet => Network::Testnet,
            Network::Testnet => Network::Regtest,
            Network::Regtest => Network::Mainnet,
        };
        prop_assert!(Address::decode_for_network(&encoded, other).is_err());
    }

    /// Fuzz target 6: arbitrary Merkle tree sizes and duplicate patterns.
    #[test]
    fn fuzz_merkle_tree_invariants(tags in prop::collection::vec(any::<u8>(), 0..32)) {
        let addr = Address::from_pubkey_hash(Network::Regtest, [0x42; 20]).encode();
        let txs: Vec<Transaction> = tags
            .iter()
            .map(|&b| Transaction {
                version: 1,
                inputs: vec![TxInput {
                    previous: OutPoint {
                        txid: Hash256::sha256d(&[b]),
                        vout: 0,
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
            })
            .collect();

        let (root, mutated) = compute_merkle_root(&txs);
        if txs.is_empty() {
            prop_assert_eq!(root, Hash256::ZERO);
            prop_assert!(!mutated);
        } else {
            // Adjacent identical leaves at even indices MUST always trigger mutation detection.
            let has_even_adj_dup = tags.as_chunks::<2>().0.iter().any(|p| p[0] == p[1]);
            if has_even_adj_dup {
                prop_assert!(mutated);
            }
        }
    }

    /// Fuzz target 7: arbitrary strings into BIP-39 wallet recovery parser.
    #[test]
    fn fuzz_wallet_recovery_never_panics(phrase in ".*") {
        let _ = Wallet::from_mnemonic(Network::Mainnet, &phrase);
        let _ = Wallet::from_mnemonic(Network::Testnet, &phrase);
        let _ = Wallet::from_mnemonic(Network::Regtest, &phrase);
    }

    /// Property: `U256::mul_div_u64` never panics and is exact for non-overflowing inputs.
    #[test]
    fn prop_u256_mul_div_exact(a in any::<u64>(), mul in any::<u64>(), div in 1u64..=u64::MAX) {
        let expected = ((a as u128) * (mul as u128)) / (div as u128);
        let got = U256::from_u64(a).mul_div_u64(mul, div);
        let expected_u256 = U256([expected as u64, (expected >> 64) as u64, 0, 0]);
        prop_assert_eq!(got, expected_u256);
    }
}
