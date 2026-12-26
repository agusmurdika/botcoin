use botcoin_core::{
    build_block_template, compute_merkle_root, mine_block_template, mine_header, resolve_db_path,
    AddBlockOutcome, Blockchain, ConsensusParams, Hash256, Mempool, Network, OutPoint, Transaction,
    TxInput, TxOutput, Wallet, COIN, MAX_TIMEWARP_SECS,
};
use std::fs;
use std::path::PathBuf;

fn unique_temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "botcoin-test-{}-{}-{}",
        name,
        std::process::id(),
        rand::random::<u32>()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn redb_atomic_persistence_fast_startup_and_reorg_recovery() {
    let dir = unique_temp_dir("redb-persist");
    let (alice, _) = Wallet::generate(Network::Regtest);
    let (bob, _) = Wallet::generate(Network::Regtest);

    // 1. Open redb-backed chain, mine 4 blocks, send a tx, mine block 5.
    let (expected_tip, expected_work, expected_utxos, expected_issued) = {
        let mut chain = Blockchain::open_or_create(&dir, Network::Regtest).unwrap();
        assert!(chain.db_size_bytes() > 0);
        let mut ts = chain.tip().header.timestamp;
        for _ in 0..4 {
            ts += 120;
            let mb = mine_block_template(&chain, None, &alice.address(), ts, 1, b"redb", None)
                .unwrap()
                .unwrap();
            chain.add_block(mb.block, ts).unwrap();
        }
        let (_, _, alice_utxos) = chain.address_utxos(&alice.address().encode());
        let (tx, _) = alice
            .build_and_sign_tx(
                &alice_utxos,
                &bob.address().encode(),
                12 * COIN,
                2,
                0,
                chain.height() + 1,
                chain.params().coinbase_maturity,
            )
            .unwrap();
        let mut mp = Mempool::new(chain.params().clone());
        let mtp = chain.median_time_past(chain.tip_hash());
        mp.add_transaction(tx, chain.utxos(), chain.height() + 1, mtp, ts + 1)
            .unwrap();

        ts += 120;
        let mb = mine_block_template(&chain, Some(&mp), &bob.address(), ts, 1, b"b5", None)
            .unwrap()
            .unwrap();
        chain.add_block(mb.block, ts).unwrap();

        // Check chainwork index & UTXO table directly inside redb.
        let store = chain.store().unwrap();
        let (best_work, best_hash, best_h) = store.best_chainwork_entry().unwrap().unwrap();
        assert_eq!(best_work, chain.tip_work());
        assert_eq!(best_hash, chain.tip_hash());
        assert_eq!(best_h, 5);
        assert_eq!(store.utxo_table_len().unwrap(), chain.utxos().len() as u64);

        (
            chain.tip_hash(),
            chain.tip_work(),
            chain.utxos().clone(),
            chain.total_issued(),
        )
    };

    // 2. Fast startup reload from redb (no full replay) must restore exact state.
    let mut reopened = Blockchain::open_or_create(&dir, Network::Regtest).unwrap();
    assert_eq!(reopened.height(), 5);
    assert_eq!(reopened.tip_hash(), expected_tip);
    assert_eq!(reopened.tip_work(), expected_work);
    assert_eq!(reopened.utxos(), &expected_utxos);
    assert_eq!(reopened.total_issued(), expected_issued);
    reopened.validate_full_chain().unwrap();

    // 3. Build a competing heavier branch (height 7) and trigger atomic redb reorg.
    let mut fork = Blockchain::for_network(Network::Regtest);
    let mut ts_f = fork.tip().header.timestamp;
    let mut fork_blocks = Vec::new();
    for _ in 0..7 {
        ts_f += 125;
        let mb = mine_block_template(&fork, None, &bob.address(), ts_f, 1, b"fork", None)
            .unwrap()
            .unwrap();
        fork_blocks.push(mb.block.clone());
        fork.add_block(mb.block, ts_f).unwrap();
    }
    let mut saw_reorg = false;
    for blk in fork_blocks {
        if let AddBlockOutcome::Reorganized {
            new_height,
            reorg_depth,
            ..
        } = reopened.add_block(blk, ts_f + 10).unwrap()
        {
            assert_eq!(new_height, 6);
            assert_eq!(reorg_depth, 5);
            saw_reorg = true;
        }
    }
    assert!(saw_reorg);
    let fork_tip = reopened.tip_hash();
    let fork_utxos = reopened.utxos().clone();
    drop(reopened);

    // 4. Restart again after reorg -> redb MUST have atomically persisted the new active chain & UTXOs!
    let after_reorg_restart = Blockchain::open_or_create(&dir, Network::Regtest).unwrap();
    assert_eq!(after_reorg_restart.height(), 7);
    assert_eq!(after_reorg_restart.tip_hash(), fork_tip);
    assert_eq!(after_reorg_restart.utxos(), &fork_utxos);
    after_reorg_restart.validate_full_chain().unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn safe_json_to_redb_migration_with_backup_and_replay_verification() {
    let dir = unique_temp_dir("json-migration");
    let legacy_json = dir.join("legacy-chain.json");
    let target_db = dir.join("migrated/chain.redb");

    let (alice, _) = Wallet::generate(Network::Regtest);
    let (bob, _) = Wallet::generate(Network::Regtest);

    // Build a legacy JSON chain with multiple blocks and a confirmed transaction.
    let mut legacy = Blockchain::for_network(Network::Regtest);
    let mut ts = legacy.tip().header.timestamp;
    for _ in 0..3 {
        ts += 120;
        let mb = mine_block_template(&legacy, None, &alice.address(), ts, 1, b"leg", None)
            .unwrap()
            .unwrap();
        legacy.add_block(mb.block, ts).unwrap();
    }
    let (_, _, alice_utxos) = legacy.address_utxos(&alice.address().encode());
    let (tx, _) = alice
        .build_and_sign_tx(
            &alice_utxos,
            &bob.address().encode(),
            8 * COIN,
            2,
            0,
            legacy.height() + 1,
            legacy.params().coinbase_maturity,
        )
        .unwrap();
    let mut mp = Mempool::new(legacy.params().clone());
    let mtp = legacy.median_time_past(legacy.tip_hash());
    mp.add_transaction(tx, legacy.utxos(), legacy.height() + 1, mtp, ts + 1)
        .unwrap();
    ts += 120;
    let mb4 = mine_block_template(&legacy, Some(&mp), &alice.address(), ts, 1, b"leg4", None)
        .unwrap()
        .unwrap();
    legacy.add_block(mb4.block, ts).unwrap();
    legacy.save_legacy_json(&legacy_json).unwrap();

    // Perform safe migration.
    let report =
        Blockchain::migrate_json_to_redb(&legacy_json, &target_db, Network::Regtest).unwrap();
    assert!(report.verified_by_replay);
    assert_eq!(report.height, 4);
    assert_eq!(report.tip_hash, legacy.tip_hash());
    assert_eq!(report.utxo_count, legacy.utxos().len());
    assert_eq!(report.total_issued, legacy.total_issued());

    // Original JSON and automatic timestamped backup MUST both still exist untouched!
    assert!(legacy_json.exists());
    assert!(report.backup_json.exists());
    assert_eq!(
        fs::read(&legacy_json).unwrap(),
        fs::read(&report.backup_json).unwrap()
    );

    // Open migrated redb directly and verify Bob's & Alice's exact balances!
    let migrated = Blockchain::open_or_create(&target_db, Network::Regtest).unwrap();
    assert_eq!(migrated.utxos(), legacy.utxos());
    let (bob_bal, _, _) = migrated.address_utxos(&bob.address().encode());
    assert_eq!(bob_bal, 8 * COIN);

    // Corrupt JSON migration MUST fail cleanly without leaving partial DB or deleting source.
    let corrupt_json = dir.join("corrupt.json");
    let corrupt_target = dir.join("corrupt.redb");
    fs::write(&corrupt_json, b"{invalid json").unwrap();
    assert!(
        Blockchain::migrate_json_to_redb(&corrupt_json, &corrupt_target, Network::Regtest).is_err()
    );
    assert!(corrupt_json.exists());
    assert!(!corrupt_target.exists());

    // Passing legacy `.json` directly to `open_or_create` auto-migrates safely into sibling `.redb`.
    let auto_migrated = Blockchain::open_or_create(&legacy_json, Network::Regtest).unwrap();
    assert_eq!(auto_migrated.tip_hash(), legacy.tip_hash());
    assert!(resolve_db_path(&legacy_json).exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn regression_invalid_side_branch_prunes_exact_invalid_subtree() {
    let dir = unique_temp_dir("invalid-fork-prune");
    let mut chain = Blockchain::open_or_create(&dir, Network::Regtest).unwrap();
    let (miner, _) = Wallet::generate(Network::Regtest);

    // Active chain reaches height 2.
    let mut ts = chain.tip().header.timestamp;
    for _ in 0..2 {
        ts += 120;
        let mb = mine_block_template(&chain, None, &miner.address(), ts, 1, b"main", None)
            .unwrap()
            .unwrap();
        chain.add_block(mb.block, ts).unwrap();
    }
    let valid_tip = chain.tip_hash();

    // Craft a side branch starting from Genesis where block B1 has an INVALID coinbase payout
    // (exceeds subsidy) — context-free structure passes, contextual UTXO check MUST catch it on reorg!
    let genesis_only = Blockchain::for_network(Network::Regtest);
    let ts_f1 = genesis_only.tip().header.timestamp + 150;
    let (mut bad_b1, _, _) =
        build_block_template(&genesis_only, None, &miner.address(), ts_f1, b"bad-b1").unwrap();
    bad_b1.transactions[0].outputs[0].value += 1; // inflation!
    let (mr1, _) = compute_merkle_root(&bad_b1.transactions);
    bad_b1.header.merkle_root = mr1;
    let (h1, _, _) = mine_header(&bad_b1.header, 1, None).unwrap();
    bad_b1.header = h1;
    let bad_b1_hash = bad_b1.hash();

    // Add bad_b1 as a shorter side branch (height 1 <= active height 2).
    let out1 = chain.add_block(bad_b1.clone(), ts_f1 + 10).unwrap();
    assert!(matches!(out1, AddBlockOutcome::SideBranch { .. }));

    // Now build B2 and B3 on top of bad_b1 so B3 has MORE cumulative work than active chain (height 3 > 2).
    let pow_limit_bits = chain.params().pow_limit_bits;
    let make_child = |parent_hash: Hash256, height: u64, ts_c: u64| {
        let cb = Transaction::coinbase(height, 25 * COIN, &miner.address(), b"child".to_vec());
        let txs = vec![cb];
        let (mr, _) = compute_merkle_root(&txs);
        let hdr = botcoin_core::BlockHeader {
            version: 1,
            previous_hash: parent_hash,
            merkle_root: mr,
            timestamp: ts_c,
            bits: pow_limit_bits,
            nonce: 0,
        };
        let (solved, _, _) = mine_header(&hdr, 1, None).unwrap();
        botcoin_core::Block {
            header: solved,
            transactions: txs,
        }
    };
    let b2 = make_child(bad_b1_hash, 2, ts_f1 + 120);
    let b2_hash = b2.hash();
    let _ = chain.add_block(b2, ts_f1 + 200).unwrap();

    let b3 = make_child(b2_hash, 3, ts_f1 + 240);
    let b3_hash = b3.hash();

    // Submitting B3 triggers reorg -> detects bad_b1 is invalid -> MUST reject AND prune bad_b1, b2, b3!
    assert!(chain.add_block(b3, ts_f1 + 300).is_err());
    assert_eq!(chain.tip_hash(), valid_tip);
    assert!(chain.is_invalid(&bad_b1_hash));
    assert!(chain.is_invalid(&b2_hash));
    assert!(chain.is_invalid(&b3_hash));
    assert!(!chain.contains_block(&bad_b1_hash));
    assert!(!chain.contains_block(&b2_hash));
    assert!(!chain.contains_block(&b3_hash));

    // Reopening from redb MUST preserve active chain AND persisted invalid set!
    drop(chain);
    let reopened = Blockchain::open_or_create(&dir, Network::Regtest).unwrap();
    assert_eq!(reopened.tip_hash(), valid_tip);
    assert!(reopened.is_invalid(&bad_b1_hash));
    reopened.validate_full_chain().unwrap();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn regression_coinbase_witness_bloat_noncanonical_hex_and_mempool_ancestor_eviction() {
    let mut chain = Blockchain::for_network(Network::Regtest);
    let (alice, _) = Wallet::generate_legacy_ed25519(Network::Regtest);
    let (bob, _) = Wallet::generate_legacy_ed25519(Network::Regtest);

    // 1. Coinbase with non-empty public_key or signature MUST be rejected.
    let mut bad_cb = Transaction::coinbase(1, 25 * COIN, &alice.address(), b"cb".to_vec());
    bad_cb.inputs[0].public_key = "aa".repeat(32);
    assert!(bad_cb.validate_structure(chain.params()).is_err());

    // 2. Non-canonical uppercase hex signature MUST be rejected by verify_input.
    let mut ts = chain.tip().header.timestamp;
    for _ in 0..3 {
        ts += 120;
        let mb = mine_block_template(&chain, None, &alice.address(), ts, 1, b"m", None)
            .unwrap()
            .unwrap();
        chain.add_block(mb.block, ts).unwrap();
    }
    let (_, _, alice_utxos) = chain.address_utxos(&alice.address().encode());
    let next_h = chain.height() + 1;
    let maturity = chain.params().coinbase_maturity;
    let mature_utxo = alice_utxos
        .into_iter()
        .find(|(_, c)| !c.coinbase || next_h >= c.height + maturity)
        .expect("at least one mature coinbase");
    let (mut parent_tx, _) = alice
        .build_and_sign_tx(
            std::slice::from_ref(&mature_utxo),
            &bob.address().encode(),
            20 * COIN,
            2,
            0,
            next_h,
            maturity,
        )
        .unwrap();
    let spent_out = mature_utxo.1.output.clone();
    parent_tx.inputs[0].signature = parent_tx.inputs[0].signature.to_ascii_uppercase();
    assert!(parent_tx
        .verify_input(0, Network::Regtest, &spent_out)
        .is_err());
    parent_tx.inputs[0].signature = parent_tx.inputs[0].signature.to_ascii_lowercase();
    assert!(parent_tx
        .verify_input(0, Network::Regtest, &spent_out)
        .is_ok());

    // 3. Mempool eviction regression: when max_txs = 1 and mempool holds `parent_tx` (low fee),
    //    submitting `child_tx` (high fee) that SPENDS `parent_tx` MUST NOT evict `parent_tx`!
    let mut small_mp = Mempool::with_limits(chain.params().clone(), 1, 1024 * 1024);
    let mtp = chain.median_time_past(chain.tip_hash());
    let parent_entry = small_mp
        .add_transaction(
            parent_tx.clone(),
            chain.utxos(),
            chain.height() + 1,
            mtp,
            ts + 1,
        )
        .unwrap();

    let parent_outpoint = OutPoint {
        txid: parent_entry.txid,
        vout: 0,
    };
    let parent_out = parent_tx.outputs[0].clone();
    let mut child_tx = Transaction {
        version: 1,
        inputs: vec![TxInput {
            previous: parent_outpoint,
            sig_alg: botcoin_core::SignatureAlgorithm::Ed25519,
            public_key: String::new(),
            signature: String::new(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            value: 10 * COIN, // huge 10 BOT fee!
            address: alice.address().encode(),
        }],
        locktime: 0,
        coinbase_height: None,
        coinbase_data: Vec::new(),
    };
    child_tx
        .sign_input(0, &bob.derive_signing_key(0), Network::Regtest, &parent_out)
        .unwrap();

    // Must reject cleanly and keep parent_tx intact (no orphaned child!).
    assert!(small_mp
        .add_transaction(child_tx, chain.utxos(), chain.height() + 1, mtp, ts + 2)
        .is_err());
    assert!(small_mp.contains(&parent_entry.txid));
    assert_eq!(small_mp.len(), 1);
}

#[test]
fn regression_bip94_timewarp_and_locktime_enforcement() {
    // 1. BIP-94 timewarp attack at retarget boundary MUST be rejected.
    let mut params = ConsensusParams::for_network(Network::Regtest);
    params.no_retargeting = false;
    params.allow_min_difficulty_blocks = false;
    params.enforce_timewarp_protection = true;
    params.difficulty_interval = 4;
    params.pow_limit_bits = 0x207f_ffff;
    params.genesis_bits = 0x207f_ffff;
    params.genesis_hash = Hash256::ZERO;
    let g = params.genesis_block();
    params.genesis_nonce = g.header.nonce;
    params.genesis_hash = g.hash();

    let mut chain = Blockchain::new(params);
    let (miner, _) = Wallet::generate_legacy_ed25519(Network::Regtest);
    let mut ts = chain.tip().header.timestamp;
    // Block 1..2 normal, Block 3 jumps forward by 2000s so MTP is still low, then Block 4 tries
    // to warp timestamp backwards by > MAX_TIMEWARP_SECS relative to Block 3.
    for delta in [120u64, 120, 2000] {
        ts += delta;
        let mb = mine_block_template(&chain, None, &miner.address(), ts, 1, b"tw", None)
            .unwrap()
            .unwrap();
        chain.add_block(mb.block, ts + 100).unwrap();
    }
    let mtp3 = chain.median_time_past(chain.tip_hash());
    let warp_ts = (ts - MAX_TIMEWARP_SECS - 10).max(mtp3 + 1);
    assert!(warp_ts > mtp3 && warp_ts + MAX_TIMEWARP_SECS < ts);

    let bits4 = chain.next_work_required(chain.tip_hash(), warp_ts).unwrap();
    let cb4 = Transaction::coinbase(4, 25 * COIN, &miner.address(), b"warp".to_vec());
    let txs4 = vec![cb4];
    let (mr4, _) = compute_merkle_root(&txs4);
    let hdr4 = botcoin_core::BlockHeader {
        version: 1,
        previous_hash: chain.tip_hash(),
        merkle_root: mr4,
        timestamp: warp_ts,
        bits: bits4,
        nonce: 0,
    };
    let (solved4, _, _) = mine_header(&hdr4, 1, None).unwrap();
    assert!(chain
        .add_block(
            botcoin_core::Block {
                header: solved4,
                transactions: txs4,
            },
            ts + 100
        )
        .is_err());

    // 2. Locktime finality check: non-final tx (locktime = 100, sequence != MAX) rejected at height 4.
    let (_, _, miner_utxos) = chain.address_utxos(&miner.address().encode());
    let next_h = chain.height() + 1;
    let maturity = chain.params().coinbase_maturity;
    let spent = miner_utxos
        .into_iter()
        .find(|(_, c)| !c.coinbase || next_h >= c.height + maturity)
        .expect("at least one mature coinbase");
    let mut locked_tx = Transaction {
        version: 1,
        inputs: vec![TxInput {
            previous: spent.0,
            sig_alg: botcoin_core::SignatureAlgorithm::Ed25519,
            public_key: String::new(),
            signature: String::new(),
            sequence: 0, // enables locktime
        }],
        outputs: vec![TxOutput {
            value: 10 * COIN,
            address: miner.address().encode(),
        }],
        locktime: 100,
        coinbase_height: None,
        coinbase_data: Vec::new(),
    };
    locked_tx
        .sign_input(
            0,
            &miner.derive_signing_key(0),
            Network::Regtest,
            &spent.1.output,
        )
        .unwrap();
    let mut mp = Mempool::new(chain.params().clone());
    assert!(mp
        .add_transaction(locked_tx, chain.utxos(), chain.height() + 1, mtp3, ts + 10)
        .is_err());
}
