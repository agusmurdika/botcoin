use botcoin_core::{
    build_block_template, compute_merkle_root, mine_block_template, mine_header,
    ml_dsa_65_sign_expanded_deterministic, ml_dsa_65_verify, ml_kem_768_decapsulate_expanded,
    ml_kem_768_encapsulate, ml_kem_768_encapsulate_deterministic, tx_signing_context,
    AddBlockOutcome, Address, Blockchain, ConsensusParams, Mempool, MlDsa65Keypair,
    MlKem768Keypair, Network, SignatureAlgorithm, Wallet, WalletFile, COIN, ML_DSA_65_PK_LEN,
    ML_DSA_65_SIG_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN, TX_VERSION_PQ, WALLET_FORMAT_PQ_V2,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::time::Instant;

fn unique_dir(label: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "botcoin-pq-{}-{}-{}",
        label,
        std::process::id(),
        rand::random::<u32>()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

/// Official NIST ACVP-Server FIPS 204 ML-DSA-65 KeyGen KAT (tcId: 26)
/// and Official NIST ACVP-Server FIPS 203 ML-KEM-768 KeyGen KAT (tcId: 26).
#[test]
fn nist_acvp_fips204_mldsa65_and_fips203_mlkem768_kats() {
    // 1. Official NIST FIPS 204 ML-DSA-65 KeyGen KAT (ACVP ML-DSA-keyGen-FIPS204 tcId 26)
    let mldsa_seed_bytes: [u8; 32] =
        hex::decode("89FA68C4FB91EF4B99881FEEC9C101B9B58387D20AC49067FCD0948EE63ABDF7")
            .unwrap()
            .try_into()
            .unwrap();
    let kp = MlDsa65Keypair::from_seed(mldsa_seed_bytes);
    let pk = kp.verifying_key_bytes();
    assert_eq!(pk.len(), ML_DSA_65_PK_LEN);
    assert_eq!(
        hex::encode(&pk[..16]).to_ascii_uppercase(),
        "27E3AEB52F14AB40D7C3650E4958D93A"
    );
    assert_eq!(
        hex::encode(&pk[pk.len() - 16..]).to_ascii_uppercase(),
        "9D28B54BD54261FD26F1B775890FC89F"
    );
    let pk_sha256 = hex::encode(Sha256::digest(&pk));
    assert_eq!(
        pk_sha256,
        "2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7"
    );

    // 2. Official NIST FIPS 203 ML-KEM-768 KeyGen KAT (ACVP ML-KEM-keyGen-FIPS203 tcId 26)
    let mut kem_seed = [0u8; 64];
    kem_seed[..32].copy_from_slice(
        &hex::decode("662F991D44C84D2580DD89393968EC2DDD33B905195C3596EC5293CD714F78CB").unwrap(),
    );
    kem_seed[32..].copy_from_slice(
        &hex::decode("C843F5583D31B7593C28859DA3A127764D124352B6A7CC5B87D74FFC22894E05").unwrap(),
    );
    let kem_kp = MlKem768Keypair::from_seed(kem_seed);
    let ek = kem_kp.encapsulation_key_bytes();
    assert_eq!(ek.len(), ML_KEM_768_EK_LEN);
    let ek_sha256 = hex::encode(Sha256::digest(&ek));
    assert_eq!(
        ek_sha256,
        "1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165"
    );

    // Deterministic encapsulation/decapsulation roundtrip on NIST KAT key.
    let m: [u8; 32] =
        hex::decode("E6FDBF2BFA64BEEAC0FC8B546BDF79004A222E0AA372258F1F403246603258DE")
            .unwrap()
            .try_into()
            .unwrap();
    let (ct, ss_enc) = ml_kem_768_encapsulate_deterministic(&ek, &m).unwrap();
    assert_eq!(ct.len(), ML_KEM_768_CT_LEN);
    let ss_dec = kem_kp.decapsulate(&ct).unwrap();
    assert_eq!(ss_enc, ss_dec);

    // 3. Official NIST FIPS 204 ML-DSA-65 SigGen KAT (ACVP ML-DSA-sigGen-FIPS204 tcId 32)
    let siggen_val: serde_json::Value =
        serde_json::from_str(include_str!("nist_mldsa65_siggen_kat.json")).unwrap();
    let sk_bytes = hex::decode(siggen_val["sk"].as_str().unwrap()).unwrap();
    let msg_bytes = hex::decode(siggen_val["message"].as_str().unwrap()).unwrap();
    let ctx_bytes = hex::decode(siggen_val["context"].as_str().unwrap()).unwrap();
    let sig_out = ml_dsa_65_sign_expanded_deterministic(&sk_bytes, &msg_bytes, &ctx_bytes).unwrap();
    assert_eq!(sig_out.len(), ML_DSA_65_SIG_LEN);
    assert_eq!(
        hex::encode(Sha256::digest(&sig_out)),
        siggen_val["signature_sha256"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&sig_out[..32]).to_ascii_uppercase(),
        siggen_val["signature_prefix"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&sig_out[sig_out.len() - 32..]).to_ascii_uppercase(),
        siggen_val["signature_suffix"].as_str().unwrap()
    );

    // 4. Official NIST FIPS 204 ML-DSA-65 SigVer KAT (ACVP ML-DSA-sigVer-FIPS204: valid tcId 32 + invalid tcId 31)
    let sigver_val: serde_json::Value =
        serde_json::from_str(include_str!("nist_mldsa65_sigver_kat.json")).unwrap();
    let v_ok = &sigver_val["valid"];
    ml_dsa_65_verify(
        &hex::decode(v_ok["pk"].as_str().unwrap()).unwrap(),
        &hex::decode(v_ok["message"].as_str().unwrap()).unwrap(),
        &hex::decode(v_ok["context"].as_str().unwrap()).unwrap(),
        &hex::decode(v_ok["signature"].as_str().unwrap()).unwrap(),
    )
    .expect("Official NIST FIPS 204 valid SigVer KAT tcId 32 MUST verify");

    let v_bad = &sigver_val["invalid"];
    assert!(
        ml_dsa_65_verify(
            &hex::decode(v_bad["pk"].as_str().unwrap()).unwrap(),
            &hex::decode(v_bad["message"].as_str().unwrap()).unwrap(),
            &hex::decode(v_bad["context"].as_str().unwrap()).unwrap(),
            &hex::decode(v_bad["signature"].as_str().unwrap()).unwrap(),
        )
        .is_err(),
        "Official NIST FIPS 204 invalid SigVer KAT tcId 31 MUST fail verification"
    );

    // 5. Official NIST FIPS 203 ML-KEM-768 Encap (tcId 26) & Decap (tcId 86) KATs
    let kem_val: serde_json::Value =
        serde_json::from_str(include_str!("nist_mlkem768_encap_decap_kat.json")).unwrap();
    let enc = &kem_val["encap"];
    let enc_ek = hex::decode(enc["ek"].as_str().unwrap()).unwrap();
    let enc_m: [u8; 32] = hex::decode(enc["m"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let (enc_ct, enc_k) = ml_kem_768_encapsulate_deterministic(&enc_ek, &enc_m).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&enc_ct)),
        enc["c_sha256"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(enc_k).to_ascii_uppercase(),
        enc["k"].as_str().unwrap()
    );

    let dec = &kem_val["decap"];
    let dec_dk = hex::decode(dec["dk"].as_str().unwrap()).unwrap();
    let dec_c = hex::decode(dec["c"].as_str().unwrap()).unwrap();
    let dec_k = ml_kem_768_decapsulate_expanded(&dec_dk, &dec_c).unwrap();
    assert_eq!(
        hex::encode(dec_k).to_ascii_uppercase(),
        dec["k"].as_str().unwrap()
    );
}

#[test]
fn mldsa65_and_mlkem768_cryptographic_security_properties() {
    // --- ML-DSA-65 ---
    let kp1 = MlDsa65Keypair::generate();
    let kp2 = MlDsa65Keypair::generate();
    let pk1 = kp1.verifying_key_bytes();
    let pk2 = kp2.verifying_key_bytes();
    assert_eq!(pk1.len(), ML_DSA_65_PK_LEN);

    let msg = b"BotCoin Post-Quantum Transaction Payload";
    let ctx_test = tx_signing_context(Network::Testnet);
    let ctx_main = tx_signing_context(Network::Mainnet);

    let sig = kp1.sign_with_context(msg, &ctx_test).unwrap();
    assert_eq!(sig.len(), ML_DSA_65_SIG_LEN);

    // Valid signature verifies.
    ml_dsa_65_verify(&pk1, msg, &ctx_test, &sig).unwrap();
    // Modified message rejected.
    assert!(ml_dsa_65_verify(&pk1, b"tampered message", &ctx_test, &sig).is_err());
    // Wrong public key rejected.
    assert!(ml_dsa_65_verify(&pk2, msg, &ctx_test, &sig).is_err());
    // Cross-network context replay rejected.
    assert!(ml_dsa_65_verify(&pk1, msg, &ctx_main, &sig).is_err());
    // Bit-flipped signature rejected.
    let mut bad_sig = sig.clone();
    bad_sig[100] ^= 0x01;
    assert!(ml_dsa_65_verify(&pk1, msg, &ctx_test, &bad_sig).is_err());
    // Truncated signature rejected.
    assert!(ml_dsa_65_verify(&pk1, msg, &ctx_test, &sig[..100]).is_err());

    // --- ML-KEM-768 ---
    let kem_a = MlKem768Keypair::generate();
    let kem_b = MlKem768Keypair::generate();
    let ek_a = kem_a.encapsulation_key_bytes();
    let ek_b = kem_b.encapsulation_key_bytes();

    let (ct_a, ss_sender) = ml_kem_768_encapsulate(&ek_a).unwrap();
    let ss_receiver = kem_a.decapsulate(&ct_a).unwrap();
    assert_eq!(ss_sender, ss_receiver);

    // Key separation: different keypair decapsulating ct_a yields unrelated secret (never matches).
    let ss_wrong_key = kem_b.decapsulate(&ct_a).unwrap();
    assert_ne!(ss_wrong_key, ss_sender);

    // Invalid/tampered ciphertext: FIPS 203 implicit rejection returns different pseudorandom secret.
    let mut bad_ct = ct_a.clone();
    bad_ct[42] ^= 0x80;
    let ss_tampered = kem_a.decapsulate(&bad_ct).unwrap();
    assert_ne!(ss_tampered, ss_sender);

    // Wrong ciphertext / public key lengths rejected with Err.
    assert!(kem_a.decapsulate(&bad_ct[..100]).is_err());
    assert!(ml_kem_768_encapsulate(&ek_b[..100]).is_err());
}

#[test]
fn pq_address_v2_wallet_v2_and_mnemonic_domain_isolation() {
    // Default wallet MUST be BotCoin PQ Wallet v2 (ML-DSA-65).
    let (pq_wallet, phrase) = Wallet::generate(Network::Testnet);
    assert_eq!(pq_wallet.algorithm(), SignatureAlgorithm::MlDsa65);
    assert!(pq_wallet.is_quantum_resistant());

    let pq_addr = pq_wallet.address();
    assert_eq!(pq_addr.version, 2);
    assert_eq!(pq_addr.algorithm, SignatureAlgorithm::MlDsa65);
    assert!(pq_addr.is_quantum_resistant());
    assert!(!pq_addr.is_legacy());
    assert!(pq_addr.pq_commitment().is_some());
    assert!(pq_addr.legacy_pubkey_hash().is_none());

    // Cross-network & typo isolation.
    let encoded = pq_addr.encode();
    assert!(encoded.starts_with("tbot1"));
    assert!(Address::decode_for_network(&encoded, Network::Mainnet).is_err());
    assert!(Address::decode_for_network(&encoded, Network::Regtest).is_err());
    let mut typo = encoded.clone();
    let last = typo.pop().unwrap();
    typo.push(if last == 'q' { 'p' } else { 'q' });
    assert!(Address::decode(&typo).is_err());

    // CRITICAL: Same 24-word mnemonic recovered as legacy Ed25519 MUST NOT produce the PQ address!
    let pq_recovered = Wallet::from_mnemonic(Network::Testnet, &phrase).unwrap();
    assert_eq!(pq_recovered.address(), pq_addr);
    let legacy_from_same_phrase =
        Wallet::from_mnemonic_legacy_ed25519(Network::Testnet, &phrase).unwrap();
    assert!(legacy_from_same_phrase.address().is_legacy());
    assert_ne!(legacy_from_same_phrase.address(), pq_addr);

    // Encrypted PQ Wallet v2 roundtrip + wrong passphrase rejection.
    let dir = unique_dir("wallet-v2");
    let wpath = dir.join("pq-wallet.json");
    pq_wallet.save(&wpath, Some("pq-pass-2026")).unwrap();
    let raw = fs::read_to_string(&wpath).unwrap();
    assert!(raw.contains(WALLET_FORMAT_PQ_V2));
    assert!(raw.contains("\"algorithm\": \"ml-dsa-65\""));
    assert!(!raw.contains("seed_hex"));

    assert!(Wallet::load(&wpath, None).is_err());
    assert!(Wallet::load(&wpath, Some("wrong")).is_err());
    let loaded = Wallet::load(&wpath, Some("pq-pass-2026")).unwrap();
    assert_eq!(loaded.algorithm(), SignatureAlgorithm::MlDsa65);
    assert_eq!(loaded.address_at(0), pq_wallet.address_at(0));
    assert_eq!(loaded.address_at(2), pq_wallet.address_at(2));

    // Regression tests: tampered KDF downgrade / CPU-DoS / tampered primary_address / algorithm mismatch MUST fail!
    let wf_orig: WalletFile = serde_json::from_str(&raw).unwrap();
    let mut wf_low_kdf = wf_orig.clone();
    wf_low_kdf.kdf_iterations = Some(1);
    assert!(Wallet::from_json_bytes(
        &serde_json::to_vec(&wf_low_kdf).unwrap(),
        Some("pq-pass-2026")
    )
    .is_err());

    let mut wf_huge_kdf = wf_orig.clone();
    wf_huge_kdf.kdf_iterations = Some(u32::MAX);
    assert!(Wallet::from_json_bytes(
        &serde_json::to_vec(&wf_huge_kdf).unwrap(),
        Some("pq-pass-2026")
    )
    .is_err());

    let mut wf_tampered_addr = wf_orig.clone();
    wf_tampered_addr.primary_address = Wallet::generate(Network::Testnet).0.address().encode();
    assert!(Wallet::from_json_bytes(
        &serde_json::to_vec(&wf_tampered_addr).unwrap(),
        Some("pq-pass-2026")
    )
    .is_err());

    let mut wf_tampered_alg = wf_orig;
    wf_tampered_alg.algorithm = SignatureAlgorithm::Ed25519;
    assert!(Wallet::from_json_bytes(
        &serde_json::to_vec(&wf_tampered_alg).unwrap(),
        Some("pq-pass-2026")
    )
    .is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn versioned_consensus_activation_mixed_blocks_sunset_utxo_migration_and_reorg() {
    let dir = unique_dir("activation");
    let mut params = ConsensusParams::for_network(Network::Regtest);
    // Activate PQ at height 3; sunset NEW legacy Ed25519 outputs at height 6!
    params.pq_activation_height = 3;
    params.legacy_output_sunset_height = Some(6);

    let mut chain = Blockchain::new(params.clone());
    let (legacy_alice, _) = Wallet::generate_legacy_ed25519(Network::Regtest);
    let (legacy_bob, _) = Wallet::generate_legacy_ed25519(Network::Regtest);
    let (pq_alice, _) = Wallet::generate(Network::Regtest);
    let (pq_bob, _) = Wallet::generate(Network::Regtest);

    let mut ts = chain.tip().header.timestamp;

    // --- Heights 1..=2 (BEFORE PQ activation): legacy works; PQ v2 MUST be rejected! ---
    for _ in 1..=2 {
        ts += 120;
        let mb = mine_block_template(&chain, None, &legacy_alice.address(), ts, 1, b"pre", None)
            .unwrap()
            .unwrap();
        chain.add_block(mb.block, ts).unwrap();
    }
    // Attempt to mine a block paying PQ v2 address at height 2+1? Height 3 IS activation, so test height 2 explicitly:
    let mut pre_chain = Blockchain::new(params.clone());
    let pre_ts = pre_chain.tip().header.timestamp + 120;
    let pre_pq_block = mine_block_template(
        &pre_chain,
        None,
        &pq_alice.address(),
        pre_ts,
        1,
        b"early-pq",
        None,
    )
    .unwrap()
    .unwrap();
    assert!(
        pre_chain.add_block(pre_pq_block.block, pre_ts).is_err(),
        "PQ v2 coinbase MUST be rejected before pq_activation_height"
    );

    // --- Height 3 (AT PQ activation): PQ v2 coinbase succeeds! ---
    ts += 120;
    let b3 = mine_block_template(&chain, None, &pq_alice.address(), ts, 1, b"act-3", None)
        .unwrap()
        .unwrap();
    assert_eq!(b3.block.transactions[0].version, TX_VERSION_PQ);
    chain.add_block(b3.block, ts).unwrap();

    // --- Height 4..5: Mine block 4 so block 3's PQ coinbase matures (maturity = 2 -> matures at height 5) ---
    ts += 120;
    let b4 = mine_block_template(&chain, None, &pq_alice.address(), ts, 1, b"b4", None)
        .unwrap()
        .unwrap();
    chain.add_block(b4.block, ts).unwrap();

    // --- Height 5 (MIXED BLOCK): legacy v1 tx + PQ ML-DSA-65 v2 tx in the SAME block! ---
    let (_, _, legacy_utxos) = chain.address_utxos(&legacy_alice.address().encode());
    let (_, _, pq_utxos) = chain.address_utxos(&pq_alice.address().encode());
    let next_h = chain.height() + 1; // 5
    let mat = chain.params().coinbase_maturity;

    let (legacy_tx, fee_leg) = legacy_alice
        .build_and_sign_tx(
            &legacy_utxos,
            &legacy_bob.address().encode(),
            5 * COIN,
            2,
            0,
            next_h,
            mat,
        )
        .unwrap();
    assert_eq!(legacy_tx.version, 1);

    let (pq_tx, fee_pq) = pq_alice
        .build_and_sign_tx(
            &pq_utxos,
            &pq_bob.address().encode(),
            10 * COIN,
            2,
            0,
            next_h,
            mat,
        )
        .unwrap();
    assert_eq!(pq_tx.version, TX_VERSION_PQ);
    assert_eq!(pq_tx.pq_sigops(), 1);

    // Verify PQ tx rejects tampered output & cross-network replay.
    let mut tampered_pq = pq_tx.clone();
    tampered_pq.outputs[0].value += 1;
    let spent_pq_coin = chain.utxos().get(&pq_tx.inputs[0].previous).unwrap();
    assert!(tampered_pq
        .verify_input(0, Network::Regtest, &spent_pq_coin.output)
        .is_err());
    assert!(pq_tx
        .verify_input(0, Network::Testnet, &spent_pq_coin.output)
        .is_err());

    let mut mp = Mempool::new(chain.params().clone());
    let mtp = chain.median_time_past(chain.tip_hash());
    mp.add_transaction(legacy_tx, chain.utxos(), next_h, mtp, ts + 1)
        .unwrap();
    mp.add_transaction(pq_tx, chain.utxos(), next_h, mtp, ts + 2)
        .unwrap();

    ts += 120;
    let b5 = mine_block_template(
        &chain,
        Some(&mp),
        &pq_alice.address(),
        ts,
        1,
        b"mixed-5",
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(b5.block.transactions.len(), 3); // coinbase + legacy_tx + pq_tx
    assert_eq!(b5.total_fees, fee_leg + fee_pq);
    chain.add_block(b5.block.clone(), ts).unwrap();
    mp.remove_for_block(&b5.block.transactions);
    assert!(mp.is_empty());

    // --- Height 6 (AT LEGACY OUTPUT SUNSET): ---
    // 1. Creating a NEW output to a legacy Ed25519 address MUST BE REJECTED (no downgrade!).
    let next_h6 = chain.height() + 1; // 6 == sunset!
    let (_, _, pq_utxos_6) = chain.address_utxos(&pq_alice.address().encode());
    let (downgrade_tx, _) = pq_alice
        .build_and_sign_tx(
            &pq_utxos_6,
            &legacy_bob.address().encode(),
            2 * COIN,
            2,
            0,
            next_h6,
            mat,
        )
        .unwrap();
    let mtp6 = chain.median_time_past(chain.tip_hash());
    assert!(
        mp.add_transaction(downgrade_tx, chain.utxos(), next_h6, mtp6, ts + 1)
            .is_err(),
        "Downgrade output to legacy Ed25519 MUST be rejected after legacy_output_sunset_height"
    );

    // 2. Migrating existing legacy Ed25519 UTXOs into a PQ ML-DSA-65 v2 address MUST SUCCEED!
    let (_, _, bob_legacy_utxos) = chain.address_utxos(&legacy_bob.address().encode());
    let (migrate_tx, migrated_amt, migrate_fee) = legacy_bob
        .build_utxo_migration_tx(
            &bob_legacy_utxos,
            &pq_bob.address().encode(),
            2,
            0,
            next_h6,
            mat,
        )
        .unwrap();
    assert_eq!(migrate_tx.version, TX_VERSION_PQ);
    mp.add_transaction(migrate_tx, chain.utxos(), next_h6, mtp6, ts + 2)
        .unwrap();

    ts += 120;
    let b6 = mine_block_template(
        &chain,
        Some(&mp),
        &pq_alice.address(),
        ts,
        1,
        b"mig-6",
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(b6.block.transactions.len(), 2);
    assert_eq!(b6.total_fees, migrate_fee);
    chain.add_block(b6.block, ts).unwrap();

    // Legacy Bob balance is now 0; PQ Bob holds original 10 BOT + migrated legacy UTXO!
    let (legacy_bob_bal, _, _) = chain.address_utxos(&legacy_bob.address().encode());
    let (pq_bob_bal, _, _) = chain.address_utxos(&pq_bob.address().encode());
    assert_eq!(legacy_bob_bal, 0);
    assert_eq!(pq_bob_bal, 10 * COIN + migrated_amt);

    // --- Reorg & redb persistence recovery with PQ blocks ---
    chain.validate_full_chain().unwrap();
    let db_dir = dir.join("pq-db");
    let mut persisted = Blockchain::open_or_create(&db_dir, Network::Regtest).unwrap();
    let mut ts_p = persisted.tip().header.timestamp;
    for _ in 0..3 {
        ts_p += 120;
        let mb = mine_block_template(&persisted, None, &pq_alice.address(), ts_p, 1, b"p", None)
            .unwrap()
            .unwrap();
        persisted.add_block(mb.block, ts_p).unwrap();
    }
    let saved_tip = persisted.tip_hash();
    let saved_utxos = persisted.utxos().clone();
    drop(persisted);

    let mut reopened = Blockchain::open_or_create(&db_dir, Network::Regtest).unwrap();
    assert_eq!(reopened.tip_hash(), saved_tip);
    assert_eq!(reopened.utxos(), &saved_utxos);

    // Reorg reopened PQ chain onto a heavier 5-block PQ fork.
    let mut fork = Blockchain::for_network(Network::Regtest);
    let mut ts_f = fork.tip().header.timestamp;
    let mut fork_blocks = Vec::new();
    for _ in 0..5 {
        ts_f += 130;
        let mb = mine_block_template(&fork, None, &pq_bob.address(), ts_f, 1, b"pfork", None)
            .unwrap()
            .unwrap();
        fork_blocks.push(mb.block.clone());
        fork.add_block(mb.block, ts_f).unwrap();
    }
    let mut reorged = false;
    for blk in fork_blocks {
        if let AddBlockOutcome::Reorganized { .. } = reopened.add_block(blk, ts_f + 10).unwrap() {
            reorged = true;
        }
    }
    assert!(reorged);
    assert_eq!(reopened.tip_hash(), fork.tip_hash());
    reopened.validate_full_chain().unwrap();

    // Ensure coinbase to legacy Ed25519 is ALSO rejected after sunset.
    let (mut bad_cb_block, _, _) =
        build_block_template(&chain, None, &legacy_alice.address(), ts + 120, b"badcb").unwrap();
    let (mr, _) = compute_merkle_root(&bad_cb_block.transactions);
    bad_cb_block.header.merkle_root = mr;
    let (hdr, _, _) = mine_header(&bad_cb_block.header, 1, None).unwrap();
    bad_cb_block.header = hdr;
    assert!(chain.add_block(bad_cb_block, ts + 120).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pq_cpu_performance_benchmarks() {
    let iters = 20u32;

    // 1. ML-DSA-65 KeyGen / Sign / Verify
    let t0 = Instant::now();
    let mut kps = Vec::with_capacity(iters as usize);
    for _ in 0..iters {
        kps.push(MlDsa65Keypair::generate());
    }
    let kg_ms = t0.elapsed().as_secs_f64() * 1000.0 / (iters as f64);

    let msg = [0x42u8; 32];
    let ctx = tx_signing_context(Network::Testnet);
    let pk = kps[0].verifying_key_bytes();

    let t1 = Instant::now();
    let mut sig = Vec::new();
    for _ in 0..iters {
        sig = kps[0].sign_with_context(&msg, &ctx).unwrap();
    }
    let sign_ms = t1.elapsed().as_secs_f64() * 1000.0 / (iters as f64);

    let t2 = Instant::now();
    for _ in 0..iters {
        ml_dsa_65_verify(&pk, &msg, &ctx, &sig).unwrap();
    }
    let verify_ms = t2.elapsed().as_secs_f64() * 1000.0 / (iters as f64);

    // 2. ML-KEM-768 KeyGen / Encap / Decap
    let t3 = Instant::now();
    let kem = MlKem768Keypair::generate();
    let ek = kem.encapsulation_key_bytes();
    let kem_kg_ms = t3.elapsed().as_secs_f64() * 1000.0;

    let t4 = Instant::now();
    let mut ct = Vec::new();
    for _ in 0..iters {
        let (c, _) = ml_kem_768_encapsulate(&ek).unwrap();
        ct = c;
    }
    let kem_enc_ms = t4.elapsed().as_secs_f64() * 1000.0 / (iters as f64);

    let t5 = Instant::now();
    for _ in 0..iters {
        let _ = kem.decapsulate(&ct).unwrap();
    }
    let kem_dec_ms = t5.elapsed().as_secs_f64() * 1000.0 / (iters as f64);

    // 3. PQ Transaction canonical size, JSON size, Mempool memory & Block validation throughput
    let (w1, _) = Wallet::generate(Network::Regtest);
    let (w2, _) = Wallet::generate(Network::Regtest);
    let mut chain = Blockchain::for_network(Network::Regtest);
    let mut ts = chain.tip().header.timestamp;
    // Mine 22 blocks so w1 has 20 mature UTXOs for a 20-tx PQ block validation benchmark.
    for _ in 0..22 {
        ts += 120;
        let mb = mine_block_template(&chain, None, &w1.address(), ts, 1, b"bench", None)
            .unwrap()
            .unwrap();
        chain.add_block(mb.block, ts).unwrap();
    }
    let (_, _, utxos) = chain.address_utxos(&w1.address().encode());
    let next_h = chain.height() + 1;
    let mat = chain.params().coinbase_maturity;
    let mtp = chain.median_time_past(chain.tip_hash());
    let mut mp = Mempool::new(chain.params().clone());

    let mut canonical_size = 0usize;
    let mut json_size = 0usize;
    let mut first_fee = 0u64;
    let mut pq_tx_count = 0usize;
    for (i, (op, coin)) in utxos
        .iter()
        .filter(|(_, c)| !c.coinbase || next_h >= c.height.saturating_add(mat))
        .take(20)
        .enumerate()
    {
        let (tx, fee) = w1
            .build_and_sign_tx(
                &[(op.clone(), coin.clone())],
                &w2.address().encode(),
                5 * COIN,
                1,
                0,
                next_h,
                mat,
            )
            .unwrap();
        if i == 0 {
            canonical_size = tx.serialized_size();
            json_size = serde_json::to_vec(&tx).unwrap().len();
            first_fee = fee;
        }
        mp.add_transaction(tx, chain.utxos(), next_h, mtp, ts + 1 + i as u64)
            .unwrap();
        pq_tx_count += 1;
    }
    let mempool_bytes = mp.total_bytes();
    assert_eq!(mp.len(), pq_tx_count);

    ts += 120;
    let pq_block = mine_block_template(&chain, Some(&mp), &w1.address(), ts, 1, b"pqblk", None)
        .unwrap()
        .unwrap();
    assert_eq!(pq_block.block.transactions.len(), pq_tx_count + 1);

    // Measure pure full block validation (header PoW + Merkle + 20x ML-DSA-65 tx sig verification + UTXO commit)
    let mut verify_chain = chain.snapshot_in_memory();
    let t_blk = Instant::now();
    verify_chain.add_block(pq_block.block.clone(), ts).unwrap();
    let block_val_ms = t_blk.elapsed().as_secs_f64() * 1000.0;
    let block_tps = (pq_tx_count as f64) / (block_val_ms / 1000.0);

    // 4. PQ Wallet create, encrypted save (PBKDF2 150k + ChaCha20-Poly1305), load & mnemonic recovery
    let wdir = unique_dir("wallet-bench");
    let wfile = wdir.join("bench-pq-wallet.json");
    let t_wcreate = Instant::now();
    let (bw, bphrase) = Wallet::generate(Network::Testnet);
    let _baddr = bw.address();
    let w_create_ms = t_wcreate.elapsed().as_secs_f64() * 1000.0;

    let t_wsave = Instant::now();
    bw.save(&wfile, Some("bench-strong-passphrase-2026"))
        .unwrap();
    let w_save_ms = t_wsave.elapsed().as_secs_f64() * 1000.0;

    let t_wload = Instant::now();
    let loaded_bw = Wallet::load(&wfile, Some("bench-strong-passphrase-2026")).unwrap();
    let w_load_ms = t_wload.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(loaded_bw.address(), bw.address());

    let t_wrec = Instant::now();
    let rec_bw = Wallet::from_mnemonic(Network::Testnet, &bphrase).unwrap();
    let _rec_addr = rec_bw.address();
    let w_recover_ms = t_wrec.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(rec_bw.address(), bw.address());
    let _ = fs::remove_dir_all(&wdir);

    println!("BENCH ML-DSA-65: keygen={kg_ms:.2}ms sign={sign_ms:.2}ms verify={verify_ms:.2}ms");
    println!(
        "BENCH ML-KEM-768: keygen={kem_kg_ms:.2}ms encap={kem_enc_ms:.2}ms decap={kem_dec_ms:.2}ms"
    );
    println!(
        "BENCH PQ-TX (1-in/2-out): canonical={canonical_size}B json={json_size}B min_fee={first_fee} bots"
    );
    println!(
        "BENCH BLOCK-VALIDATION ({pq_tx_count} PQ txs): {block_val_ms:.2}ms ({block_tps:.1} PQ tx/s), block_size={}B",
        pq_block.block.serialized_size()
    );
    println!(
        "BENCH MEMPOOL ({pq_tx_count} PQ txs): tracked={mempool_bytes}B ({:.1} KiB), avg={}B/tx",
        mempool_bytes as f64 / 1024.0,
        mempool_bytes / pq_tx_count
    );
    println!(
        "BENCH WALLET-V2: create+addr={w_create_ms:.2}ms encrypted_save={w_save_ms:.2}ms encrypted_load={w_load_ms:.2}ms mnemonic_recover={w_recover_ms:.2}ms"
    );

    assert!(canonical_size > 5_200 && canonical_size < 6_000);
    assert!(verify_ms < 500.0);
}
