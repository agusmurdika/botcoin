use botcoin_core::{
    build_block_template, calculate_next_work_required, compute_merkle_root, mine_block_template,
    mine_header, AddBlockOutcome, Address, Blockchain, ConsensusParams, Hash256, Mempool, Network,
    OutPoint, Transaction, TxInput, TxOutput, Wallet, COIN, MAX_FUTURE_BLOCK_TIME,
};
use std::fs;

fn regtest_now(chain: &Blockchain) -> u64 {
    chain.tip().header.timestamp + 120
}

#[test]
fn network_isolation_and_genesis_distinct() {
    let main = ConsensusParams::for_network(Network::Mainnet);
    let test = ConsensusParams::for_network(Network::Testnet);
    let reg = ConsensusParams::for_network(Network::Regtest);

    // Distinct genesis hashes, network magics, ports, and address HRPs.
    assert_ne!(main.genesis_hash, test.genesis_hash);
    assert_ne!(test.genesis_hash, reg.genesis_hash);
    assert_ne!(main.genesis_hash, reg.genesis_hash);
    assert_ne!(main.magic, test.magic);
    assert_ne!(test.magic, reg.magic);
    // Must never collide with Bitcoin mainnet magic (0xF9BEB4D9 / 0xD9B4BEF9) or port 8333.
    assert_ne!(main.magic, [0xf9, 0xbe, 0xb4, 0xd9]);
    assert_ne!(main.magic, [0xd9, 0xb4, 0xbe, 0xf9]);
    assert_ne!(Network::Mainnet.default_p2p_port(), 8333);
    assert_ne!(Network::Mainnet.default_rpc_port(), 8332);

    // Print deterministic genesis values so we can verify/freeze them cleanly.
    println!(
        "GENESIS mainnet nonce={} hash={}",
        main.genesis_nonce, main.genesis_hash
    );
    println!(
        "GENESIS testnet nonce={} hash={}",
        test.genesis_nonce, test.genesis_hash
    );
    println!(
        "GENESIS regtest nonce={} hash={}",
        reg.genesis_nonce, reg.genesis_hash
    );

    // Verify each genesis block passes full PoW & merkle validation.
    for p in [&main, &test, &reg] {
        let g = p.genesis_block();
        assert_eq!(g.hash(), p.genesis_hash);
        g.header.check_pow(p).expect("genesis pow valid");
        g.verify_merkle_root().expect("genesis merkle valid");
    }

    // Reject Bitcoin addresses & cross-network BotCoin addresses.
    assert!(Address::decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_err());
    assert!(Address::decode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").is_err());
    let (w_main, _) = Wallet::generate(Network::Mainnet);
    let (w_test, _) = Wallet::generate(Network::Testnet);
    assert!(w_main.address().encode().starts_with("bot1"));
    assert!(w_test.address().encode().starts_with("tbot1"));
    assert!(Address::decode_for_network(&w_main.address().encode(), Network::Testnet).is_err());
}

#[test]
fn u256_compact_bits_and_chainwork_monotonicity() {
    use botcoin_core::U256;

    let easy_bits = 0x207f_ffffu32;
    let med_bits = 0x1f0f_ffffu32;
    let hard_bits = 0x1e0f_ffffu32;

    let (easy_t, neg, ovf) = U256::from_compact(easy_bits);
    assert!(!neg && !ovf);
    assert_eq!(easy_t.to_compact(), easy_bits);

    let w_easy = U256::block_work(easy_bits);
    let w_med = U256::block_work(med_bits);
    let w_hard = U256::block_work(hard_bits);
    assert!(w_easy > U256::ZERO);
    assert!(w_med > w_easy);
    assert!(w_hard > w_med);

    // Negative sign bit and zero mantissa rejected.
    let (_, neg_flag, _) = U256::from_compact(0x1d80_0001);
    assert!(neg_flag);
    assert_eq!(U256::block_work(0x1d80_0001), U256::ZERO);
}

#[test]
fn difficulty_retarget_clamping_and_epoch_transition() {
    let mut params = ConsensusParams::for_network(Network::Regtest);
    params.no_retargeting = false;
    params.allow_min_difficulty_blocks = false;
    params.enforce_timewarp_protection = true;
    params.difficulty_interval = 4;
    params.target_block_secs = 120;
    params.pow_limit_bits = 0x207f_ffff;
    params.genesis_bits = 0x200f_ffff;
    params.genesis_hash = Hash256::ZERO;
    let g = params.genesis_block();
    params.genesis_nonce = g.header.nonce;
    params.genesis_hash = g.hash();

    // Faster than target -> target gets smaller (harder), clamped at 1/4 of target_timespan.
    let target_span = params.target_timespan(); // 480s
    let faster_bits = calculate_next_work_required(1_000 + 10, 1_000, params.genesis_bits, &params);
    let (old_t, _, _) = botcoin_core::U256::from_compact(params.genesis_bits);
    let (faster_t, _, _) = botcoin_core::U256::from_compact(faster_bits);
    assert!(faster_t < old_t);
    // Clamped to exact 1/4x target (not 10/480).
    let expected_min = old_t.mul_div_u64(target_span / 4, target_span);
    assert_eq!(faster_bits, expected_min.to_compact());

    // Slower than target -> target gets larger (easier), clamped to 4x and <= pow_limit.
    let slower_bits = calculate_next_work_required(
        1_000 + target_span * 20,
        1_000,
        params.genesis_bits,
        &params,
    );
    let (slower_t, _, _) = botcoin_core::U256::from_compact(slower_bits);
    assert!(slower_t > old_t);
    assert!(slower_t <= params.pow_limit());

    // End-to-end chain test across retarget boundary at height 4.
    let mut chain = Blockchain::new(params.clone());
    let (miner, _) = Wallet::generate(Network::Regtest);
    let mut ts = chain.tip().header.timestamp;
    for h in 1..=4 {
        ts += 30; // 4x faster than 120s target
        let mb = mine_block_template(&chain, None, &miner.address(), ts, 1, b"retarget", None)
            .unwrap()
            .unwrap();
        if h == 4 {
            // Difficulty MUST have increased (target smaller) at height 4!
            let (new_t, _, _) = botcoin_core::U256::from_compact(mb.block.header.bits);
            assert!(new_t < old_t);
            // Tampering bits back to old_bits must be rejected by consensus!
            let mut bad = mb.block.clone();
            bad.header.bits = params.genesis_bits;
            let (bad_hdr, _, _) = mine_header(&bad.header, 1, None).unwrap();
            bad.header = bad_hdr;
            assert!(chain.add_block(bad, ts + 10).is_err());
        }
        chain.add_block(mb.block, ts + 10).unwrap();
    }
    assert_eq!(chain.height(), 4);
    chain.validate_full_chain().unwrap();
}

#[test]
fn merkle_mutation_cve_2012_2459_rejected() {
    let (w, _) = Wallet::generate(Network::Regtest);
    let cb = Transaction::coinbase(1, 25 * COIN, &w.address(), b"cb".to_vec());
    let tx1 = Transaction {
        version: 1,
        inputs: vec![TxInput {
            previous: OutPoint {
                txid: Hash256::sha256d(b"dummy1"),
                vout: 0,
            },
            sig_alg: botcoin_core::SignatureAlgorithm::Ed25519,
            public_key: String::new(),
            signature: String::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: 1000,
            address: w.address().encode(),
        }],
        locktime: 0,
        coinbase_height: None,
        coinbase_data: Vec::new(),
    };
    let tx2 = Transaction {
        version: 1,
        inputs: vec![TxInput {
            previous: OutPoint {
                txid: Hash256::sha256d(b"dummy2"),
                vout: 0,
            },
            sig_alg: botcoin_core::SignatureAlgorithm::Ed25519,
            public_key: String::new(),
            signature: String::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: 2000,
            address: w.address().encode(),
        }],
        locktime: 0,
        coinbase_height: None,
        coinbase_data: Vec::new(),
    };
    let (root_3, mutated_3) = compute_merkle_root(&[cb.clone(), tx1.clone(), tx2.clone()]);
    assert!(!mutated_3);
    // CVE-2012-2459 leaf duplication: [cb, tx1, tx2, tx2] has the EXACT same root as [cb, tx1, tx2]!
    let (root_dup_leaf, mutated_leaf) =
        compute_merkle_root(&[cb.clone(), tx1.clone(), tx2.clone(), tx2]);
    assert_eq!(root_dup_leaf, root_3);
    assert!(mutated_leaf);

    // CVE-2012-2459 inner-node duplication (exact Bitcoin Core merkle.cpp diagram):
    // [t0, t1, t2, t3, t4, t5] (6 leaves) and [t0, t1, t2, t3, t4, t5, t4, t5] (8 leaves)
    // produce the EXACT same Merkle root because level-1 node F=H(t4,t5) is duplicated!
    let make_tx = |tag: &[u8]| Transaction {
        version: 1,
        inputs: vec![TxInput {
            previous: OutPoint {
                txid: Hash256::sha256d(tag),
                vout: 0,
            },
            sig_alg: botcoin_core::SignatureAlgorithm::Ed25519,
            public_key: String::new(),
            signature: String::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: 1000,
            address: w.address().encode(),
        }],
        locktime: 0,
        coinbase_height: None,
        coinbase_data: Vec::new(),
    };
    let t = [
        cb,
        make_tx(b"1"),
        make_tx(b"2"),
        make_tx(b"3"),
        make_tx(b"4"),
        make_tx(b"5"),
    ];
    let (root_6, mutated_6) = compute_merkle_root(&t);
    assert!(!mutated_6);
    let mut t8 = t.to_vec();
    t8.push(t[4].clone());
    t8.push(t[5].clone());
    let (root_8, mutated_8) = compute_merkle_root(&t8);
    assert_eq!(root_8, root_6);
    assert!(mutated_8);
}

#[test]
fn tx_validation_signatures_double_spend_maturity_and_replay() {
    let mut chain = Blockchain::for_network(Network::Regtest);
    let (alice, _) = Wallet::generate_legacy_ed25519(Network::Regtest);
    let (bob, _) = Wallet::generate_legacy_ed25519(Network::Regtest);
    let (eve, _) = Wallet::generate_legacy_ed25519(Network::Regtest);

    // Mine block 1 to Alice (coinbase maturity on Regtest = 2).
    let ts1 = regtest_now(&chain);
    let b1 = mine_block_template(&chain, None, &alice.address(), ts1, 1, b"b1", None)
        .unwrap()
        .unwrap();
    let cb1_outpoint = OutPoint {
        txid: b1.block.transactions[0].txid(),
        vout: 0,
    };
    let cb1_output = b1.block.transactions[0].outputs[0].clone();
    chain.add_block(b1.block, ts1).unwrap();

    // Attempt to spend immature coinbase at height 2 (needs height >= 1 + 2 = 3) -> MUST FAIL.
    let mut immature_tx = Transaction {
        version: 1,
        inputs: vec![TxInput {
            previous: cb1_outpoint.clone(),
            sig_alg: botcoin_core::SignatureAlgorithm::Ed25519,
            public_key: String::new(),
            signature: String::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: 10 * COIN,
            address: bob.address().encode(),
        }],
        locktime: 0,
        coinbase_height: None,
        coinbase_data: Vec::new(),
    };
    immature_tx
        .sign_input(
            0,
            &alice.derive_signing_key(0),
            Network::Regtest,
            &cb1_output,
        )
        .unwrap();

    let mut mp = Mempool::new(chain.params().clone());
    let mtp = chain.median_time_past(chain.tip_hash());
    assert!(mp
        .add_transaction(
            immature_tx.clone(),
            chain.utxos(),
            chain.height() + 1,
            mtp,
            ts1 + 10
        )
        .is_err());

    // Mine block 2 so block 1's coinbase matures at height 3.
    let ts2 = regtest_now(&chain);
    let b2 = mine_block_template(&chain, None, &eve.address(), ts2, 1, b"b2", None)
        .unwrap()
        .unwrap();
    chain.add_block(b2.block, ts2).unwrap();

    // Now Alice builds a valid spend of 10 BOT to Bob using Wallet::build_and_sign_tx.
    let (_, _, alice_utxos) = chain.address_utxos(&alice.address().encode());
    let (valid_tx, fee) = alice
        .build_and_sign_tx(
            &alice_utxos,
            &bob.address().encode(),
            10 * COIN,
            2,
            0,
            chain.height() + 1,
            chain.params().coinbase_maturity,
        )
        .unwrap();

    // Cross-network signature verification MUST fail!
    assert!(valid_tx
        .verify_input(0, Network::Testnet, &cb1_output)
        .is_err());

    // Tampered signature MUST fail!
    let mut forged = valid_tx.clone();
    forged.outputs[0].value += 1;
    assert!(forged
        .verify_input(0, Network::Regtest, &cb1_output)
        .is_err());

    // Duplicate input inside single tx (CVE-2018-17144) MUST fail!
    let mut dup_in = valid_tx.clone();
    dup_in.inputs.push(dup_in.inputs[0].clone());
    assert!(dup_in.validate_structure(chain.params()).is_err());

    // Add valid_tx to mempool.
    let mtp2 = chain.median_time_past(chain.tip_hash());
    mp.add_transaction(
        valid_tx.clone(),
        chain.utxos(),
        chain.height() + 1,
        mtp2,
        ts2 + 10,
    )
    .unwrap();
    assert_eq!(mp.len(), 1);

    // Double-spend attempt in mempool MUST fail!
    let (double_spend_tx, _) = alice
        .build_and_sign_tx(
            &alice_utxos,
            &eve.address().encode(),
            5 * COIN,
            5,
            0,
            chain.height() + 1,
            chain.params().coinbase_maturity,
        )
        .unwrap();
    assert!(mp
        .add_transaction(
            double_spend_tx.clone(),
            chain.utxos(),
            chain.height() + 1,
            mtp2,
            ts2 + 11
        )
        .is_err());

    // Mine block 3 including valid_tx from mempool -> Eve earns subsidy + fee!
    let ts3 = regtest_now(&chain);
    let b3 = mine_block_template(&chain, Some(&mp), &eve.address(), ts3, 1, b"b3", None)
        .unwrap()
        .unwrap();
    assert_eq!(b3.block.transactions.len(), 2);
    assert_eq!(b3.total_fees, fee);
    assert_eq!(b3.block.transactions[0].outputs[0].value, b3.subsidy + fee);

    // Tampered coinbase paying subsidy + fee + 1 MUST be rejected!
    let mut greedy = b3.block.clone();
    greedy.transactions[0].outputs[0].value += 1;
    let (mr, _) = compute_merkle_root(&greedy.transactions);
    greedy.header.merkle_root = mr;
    let (gh, _, _) = mine_header(&greedy.header, 1, None).unwrap();
    greedy.header = gh;
    assert!(chain.add_block(greedy, ts3).is_err());

    // Connect valid block 3.
    chain.add_block(b3.block.clone(), ts3).unwrap();
    mp.remove_for_block(&b3.block.transactions);
    assert!(mp.is_empty());

    // Verify balances: Bob has 10 BOT, Alice has 25 - 10 - fee BOT.
    let (bob_bal, _, _) = chain.address_utxos(&bob.address().encode());
    let (alice_bal, _, _) = chain.address_utxos(&alice.address().encode());
    assert_eq!(bob_bal, 10 * COIN);
    assert_eq!(alice_bal, 25 * COIN - 10 * COIN - fee);

    // Double-spend in block 4 MUST be rejected by consensus!
    let ts4 = regtest_now(&chain);
    let (mut bad_b4, _, _) =
        build_block_template(&chain, None, &eve.address(), ts4, b"bad").unwrap();
    bad_b4.transactions.push(double_spend_tx);
    let (mr4, _) = compute_merkle_root(&bad_b4.transactions);
    bad_b4.header.merkle_root = mr4;
    let (h4, _, _) = mine_header(&bad_b4.header, 1, None).unwrap();
    bad_b4.header = h4;
    assert!(chain.add_block(bad_b4, ts4).is_err());

    // Timestamp rules: timestamp <= MTP or > now + MAX_FUTURE_BLOCK_TIME rejected.
    let (mut old_ts_block, _, _) =
        build_block_template(&chain, None, &eve.address(), ts4, b"old").unwrap();
    old_ts_block.header.timestamp = chain.median_time_past(chain.tip_hash());
    let (oh, _, _) = mine_header(&old_ts_block.header, 1, None).unwrap();
    old_ts_block.header = oh;
    assert!(chain.add_block(old_ts_block, ts4).is_err());

    let future_ts = ts4 + MAX_FUTURE_BLOCK_TIME + 600;
    let (mut fut_block, _, _) =
        build_block_template(&chain, None, &eve.address(), future_ts, b"fut").unwrap();
    let (fh, _, _) = mine_header(&fut_block.header, 1, None).unwrap();
    fut_block.header = fh;
    assert!(chain.add_block(fut_block, ts4).is_err());

    // Full save & consensus replay reload from disk (legacy JSON + auto-migration to redb).
    let tmp_dir = std::env::temp_dir().join(format!(
        "botcoin-chain-test-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    fs::create_dir_all(&tmp_dir).unwrap();
    let tmp = tmp_dir.join("chain.json");
    chain.save(&tmp).unwrap();
    let reloaded = Blockchain::load_or_genesis(&tmp, Network::Regtest).unwrap();
    assert_eq!(reloaded.tip_hash(), chain.tip_hash());
    assert_eq!(reloaded.utxos(), chain.utxos());
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn cumulative_work_reorg_and_orphan_resolution() {
    let (miner_a, _) = Wallet::generate(Network::Regtest);
    let (miner_b, _) = Wallet::generate(Network::Regtest);

    // Branch A: height 2
    let mut chain_a = Blockchain::for_network(Network::Regtest);
    let mut chain_b = Blockchain::for_network(Network::Regtest);

    let mut ts = chain_a.tip().header.timestamp;
    for _ in 0..2 {
        ts += 120;
        let mb = mine_block_template(&chain_a, None, &miner_a.address(), ts, 1, b"A", None)
            .unwrap()
            .unwrap();
        chain_a.add_block(mb.block, ts).unwrap();
    }
    assert_eq!(chain_a.height(), 2);

    // Branch B: height 4 (more cumulative work)
    let mut b_blocks = Vec::new();
    let mut ts_b = chain_b.tip().header.timestamp;
    for _ in 0..4 {
        ts_b += 130;
        let mb = mine_block_template(&chain_b, None, &miner_b.address(), ts_b, 1, b"B", None)
            .unwrap()
            .unwrap();
        b_blocks.push(mb.block.clone());
        chain_b.add_block(mb.block, ts_b).unwrap();
    }
    assert_eq!(chain_b.height(), 4);

    // Deliver B's blocks OUT OF ORDER to chain_a (block 4, 3, 2 as orphans, then block 1!).
    for blk in b_blocks[1..].iter().rev() {
        let out = chain_a.add_block(blk.clone(), ts_b + 100).unwrap();
        assert!(matches!(out, AddBlockOutcome::Orphan { .. }));
    }
    assert_eq!(chain_a.orphan_count(), 3);
    assert_eq!(chain_a.height(), 2);

    // Delivering B's block 1 unlocks orphans 2, 3, 4 and triggers automatic reorg to B's tip!
    let _ = chain_a.add_block(b_blocks[0].clone(), ts_b + 100).unwrap();
    assert_eq!(chain_a.orphan_count(), 0);
    assert_eq!(chain_a.height(), 4);
    assert_eq!(chain_a.tip_hash(), chain_b.tip_hash());
    assert_eq!(chain_a.utxos(), chain_b.utxos());
    chain_a.validate_full_chain().unwrap();
}
