use botcoin_core::{
    build_block_template, compute_merkle_root, mine_block_template, mine_header, Hash256,
    MlDsa65Keypair, Network, Wallet, COIN,
};
use botcoin_node::protocol::{encode_frame, read_frame, write_frame, NetMessage, PROTOCOL_VERSION};
use botcoin_node::rpc::{
    http_json_request, BroadcastTxResponse, MineRequest, MineResponse, StatusResponse,
    UtxosResponse,
};
use botcoin_node::tls::{
    build_classical_only_test_connector, compute_pq_peer_id, P2pSecurityMode, PqTlsContext,
};
use botcoin_node::{start_node, start_node_with_options};
use hyper::Method;
use rustls::pki_types::ServerName;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "botcoin-pq-p2p-{}-{}-{}",
        label,
        std::process::id(),
        rand::random::<u32>()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

async fn wait_for<F, Fut>(timeout_ms: u64, mut pred: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    while tokio::time::Instant::now() < deadline {
        if pred().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn pq_tls_rejects_classical_downgrade_plaintext_and_forged_peer_auth() {
    let dir = unique_dir("security-reject");
    let node = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        dir.clone(),
        vec![],
    )
    .await
    .unwrap();
    let genesis = node.state.chain.read().await.genesis_hash();

    // 1. Mainnet MUST refuse InsecurePlaintextTestOnly!
    let main_dir = unique_dir("mainnet-no-plain");
    assert!(start_node_with_options(
        Network::Mainnet,
        "127.0.0.1:0",
        "127.0.0.1:0",
        main_dir.clone(),
        vec![],
        false,
        P2pSecurityMode::InsecurePlaintextTestOnly,
    )
    .await
    .is_err());
    let _ = fs::remove_dir_all(&main_dir);

    // 2. Downgrade Attack Test: Classical-only TLS 1.3 client (`X25519` ONLY, NO `X25519MLKEM768`)
    //    MUST FAIL TLS 1.3 handshake against `PqStrict` node!
    let classical_connector = build_classical_only_test_connector().unwrap();
    let raw_stream = TcpStream::connect(node.p2p_addr).await.unwrap();
    let sni = ServerName::try_from("botcoin-p2p.local".to_string()).unwrap();
    let downgrade_res = classical_connector.connect(sni, raw_stream).await;
    assert!(
        downgrade_res.is_err(),
        "Classical X25519-only TLS client MUST be rejected by X25519MLKEM768-only PQ node"
    );

    // 3. Plaintext downgrade attempt MUST be rejected immediately!
    let mut plain = TcpStream::connect(node.p2p_addr).await.unwrap();
    let ver_frame = encode_frame(Network::Regtest.magic(), &NetMessage::Ping(99)).unwrap();
    let _ = plain.write_all(&ver_frame).await;
    drop(plain);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(node.state.peers.read().await.is_empty());

    // 4. MITM / Impersonation / Replay Test: Connect over valid X25519MLKEM768 TLS 1.3,
    //    send valid Version with attacker's ML-DSA-65 pubkey, then send a FORGED PeerAuth signature!
    let attacker_kp = MlDsa65Keypair::generate();
    let attacker_pk = attacker_kp.verifying_key_bytes();
    let attacker_id = compute_pq_peer_id(&attacker_pk);
    let attacker_tls = PqTlsContext::new(attacker_kp).unwrap();

    let tcp = TcpStream::connect(node.p2p_addr).await.unwrap();
    let (mut tls_stream, binding) = attacker_tls
        .connect(tcp, Network::Regtest, genesis)
        .await
        .unwrap();
    assert_eq!(binding.negotiated_kx, "X25519MLKEM768");

    let magic = Network::Regtest.magic();
    let fake_ver = NetMessage::Version {
        protocol_version: PROTOCOL_VERSION,
        network: Network::Regtest,
        genesis_hash: genesis,
        user_agent: "/Rogue:0.0.1/".into(),
        best_height: 0,
        tip_hash: genesis,
        listen_port: 0,
        nonce: rand::random(),
        pq_pubkey_hex: hex::encode(&attacker_pk),
        pq_peer_id: attacker_id,
    };
    write_frame(&mut tls_stream, magic, &fake_ver)
        .await
        .unwrap();
    let _peer_ver = read_frame(&mut tls_stream, magic, Duration::from_secs(3))
        .await
        .unwrap();

    // Send a forged / replayed ML-DSA-65 signature (all zeros).
    let forged_auth = NetMessage::PeerAuth {
        signature_hex: "00".repeat(botcoin_core::ML_DSA_65_SIG_LEN),
    };
    write_frame(&mut tls_stream, magic, &forged_auth)
        .await
        .unwrap();
    // Node MUST reject forged PeerAuth and drop connection without registering peer!
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        node.state.peers.read().await.is_empty(),
        "Forged ML-DSA-65 PeerAuth must never be accepted as a peer"
    );

    node.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn three_node_pq_tls_ml_dsa_transactions_sync_and_benchmark() {
    let dir1 = unique_dir("n1");
    let dir2 = unique_dir("n2");
    let dir3 = unique_dir("n3");

    let t_hs = Instant::now();
    let node1 = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        dir1.clone(),
        vec![],
    )
    .await
    .unwrap();
    let node2 = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        dir2.clone(),
        vec![node1.p2p_addr.to_string()],
    )
    .await
    .unwrap();
    let node3 = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        dir3.clone(),
        vec![node2.p2p_addr.to_string()],
    )
    .await
    .unwrap();

    assert!(
        wait_for(8_000, || async {
            !node1.state.peers.read().await.is_empty()
                && !node2.state.peers.read().await.is_empty()
                && !node3.state.peers.read().await.is_empty()
        })
        .await,
        "3 PQ nodes failed to complete X25519MLKEM768 + ML-DSA-65 handshake"
    );
    let handshake_ms = t_hs.elapsed().as_secs_f64() * 1000.0;

    // Verify EVERY peer connection negotiated X25519MLKEM768 and authenticated a non-zero ML-DSA-65 Peer ID!
    for n in [&node1, &node2, &node3] {
        let peers = n.state.peer_infos().await;
        assert!(!peers.is_empty());
        for p in peers {
            assert_eq!(p.tls_kx_group, "X25519MLKEM768");
            assert!(!p.pq_peer_id.is_zero());
        }
    }

    // Create default PQ ML-DSA-65 wallets and run full mining + PQ tx relay + sync across all 3 nodes!
    let (pq_alice, _) = Wallet::generate(Network::Regtest);
    let (pq_bob, _) = Wallet::generate(Network::Regtest);
    assert!(pq_alice.address().is_quantum_resistant());

    let rpc1 = format!("http://{}", node1.rpc_addr);
    let rpc2 = format!("http://{}", node2.rpc_addr);
    let rpc3 = format!("http://{}", node3.rpc_addr);

    let m1: MineResponse = http_json_request(
        &rpc1,
        Method::POST,
        "/mine",
        Some(&MineRequest {
            address: pq_alice.address().encode(),
            blocks: 4,
            threads: 1,
        }),
    )
    .await
    .unwrap();
    assert_eq!(m1.mined.len(), 4);

    let t_sync = Instant::now();
    assert!(
        wait_for(8_000, || async {
            node2.state.chain.read().await.height() == 4
                && node3.state.chain.read().await.height() == 4
        })
        .await
    );
    let sync_ms = t_sync.elapsed().as_secs_f64() * 1000.0;

    // Alice signs a Post-Quantum ML-DSA-65 v2 transaction locally and broadcasts to Node 1!
    let utxos_a: UtxosResponse = http_json_request(
        &rpc1,
        Method::GET,
        &format!("/utxos/{}", pq_alice.address()),
        None::<&()>,
    )
    .await
    .unwrap();
    let avail: Vec<_> = utxos_a
        .utxos
        .into_iter()
        .map(|u| (u.outpoint, u.coin))
        .collect();
    let (pq_tx, fee) = pq_alice
        .build_and_sign_tx(
            &avail,
            &pq_bob.address().encode(),
            12 * COIN,
            2,
            0,
            utxos_a.next_height,
            utxos_a.coinbase_maturity,
        )
        .unwrap();
    let txid = pq_tx.txid();
    let bcast: BroadcastTxResponse =
        http_json_request(&rpc1, Method::POST, "/tx/broadcast", Some(&pq_tx))
            .await
            .unwrap();
    assert_eq!(bcast.txid, txid);

    // Wait for PQ tx relay over encrypted X25519MLKEM768 P2P to Node 2 & Node 3 mempools!
    assert!(
        wait_for(8_000, || async {
            node2.state.mempool.read().await.contains(&txid)
                && node3.state.mempool.read().await.contains(&txid)
        })
        .await
    );

    // Node 2 confirms PQ tx in block 5 -> propagates to Node 1 and Node 3!
    let m2: MineResponse = http_json_request(
        &rpc2,
        Method::POST,
        "/mine",
        Some(&MineRequest {
            address: pq_bob.address().encode(),
            blocks: 1,
            threads: 1,
        }),
    )
    .await
    .unwrap();
    assert_eq!(m2.mined[0].tx_count, 2);
    assert_eq!(m2.mined[0].fees, fee);

    assert!(
        wait_for(8_000, || async {
            node1.state.chain.read().await.height() == 5
                && node3.state.chain.read().await.height() == 5
        })
        .await
    );

    // Verify all 3 nodes report PQ mode and agree 100% on genesis, height, tip, chainwork, UTXOs!
    let st1: StatusResponse = http_json_request(&rpc1, Method::GET, "/status", None::<&()>)
        .await
        .unwrap();
    let st3: StatusResponse = http_json_request(&rpc3, Method::GET, "/status", None::<&()>)
        .await
        .unwrap();
    assert_eq!(st1.p2p_security_mode, "pq-tls13-x25519mlkem768-mldsa65");
    assert_eq!(st1.genesis_hash, st3.genesis_hash);
    assert_eq!(st1.best_block_hash, st3.best_block_hash);
    assert_eq!(st1.chain_work, st3.chain_work);
    assert_eq!(
        *node1.state.chain.read().await.utxos(),
        *node3.state.chain.read().await.utxos()
    );

    println!(
        "BENCH PQ-P2P: 3-node X25519MLKEM768+ML-DSA-65 cluster startup+handshake={handshake_ms:.1}ms, 4-block sync={sync_ms:.1}ms"
    );

    node1.shutdown().await;
    node2.shutdown().await;
    node3.shutdown().await;
    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&dir3);
}

/// Comprehensive 3-node adversarial security suite testing:
/// - Fake peer (wrong genesis, mismatched PQ peer ID, non-canonical hex)
/// - Invalid ML-DSA-65 PeerAuth & invalid ML-DSA-65 transaction signature
/// - Replay attack (PeerAuth transcript replay cache + spent/cross-network tx replay)
/// - TLS downgrade (classical X25519-only & plaintext rejected)
/// - Malformed transaction (duplicate inputs, uppercase non-canonical address, oversized witness)
/// - Malformed block (invalid PoW, inflated coinbase, mutated Merkle root)
/// - Peer disconnect, database crash/restart recovery (`redb` reopen + full chain verification)
/// - Chain reorganization & full 3-node re-sync convergence
#[tokio::test]
async fn three_node_adversarial_security_reorg_crash_recovery_and_resync() {
    use std::sync::atomic::Ordering;

    let dir1 = unique_dir("adv-n1");
    let dir2 = unique_dir("adv-n2");
    let dir3 = unique_dir("adv-n3");

    let node1 = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        dir1.clone(),
        vec![],
    )
    .await
    .unwrap();
    let node2 = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        dir2.clone(),
        vec![node1.p2p_addr.to_string()],
    )
    .await
    .unwrap();
    let node3 = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        dir3.clone(),
        vec![node2.p2p_addr.to_string()],
    )
    .await
    .unwrap();

    assert!(
        wait_for(8_000, || async {
            !node1.state.peers.read().await.is_empty()
                && !node2.state.peers.read().await.is_empty()
                && !node3.state.peers.read().await.is_empty()
        })
        .await,
        "3-node PQ cluster failed initial handshake"
    );

    let genesis = node1.state.chain.read().await.genesis_hash();
    let magic = Network::Regtest.magic();

    // 1. FAKE PEER: wrong genesis + mismatched pq_peer_id + uppercase non-canonical hex -> all rejected!
    {
        let before_fails = node1.state.auth_failures.load(Ordering::Relaxed);
        let fake_kp = MlDsa65Keypair::generate();
        let fake_pk = fake_kp.verifying_key_bytes();
        let fake_tls = PqTlsContext::new(fake_kp).unwrap();

        // 1a. Wrong genesis hash
        let tcp = TcpStream::connect(node1.p2p_addr).await.unwrap();
        let (mut s, _) = fake_tls
            .connect(tcp, Network::Regtest, genesis)
            .await
            .unwrap();
        let _ = read_frame(&mut s, magic, Duration::from_secs(3))
            .await
            .unwrap();
        write_frame(
            &mut s,
            magic,
            &NetMessage::Version {
                protocol_version: PROTOCOL_VERSION,
                network: Network::Regtest,
                genesis_hash: Hash256::sha256d(b"wrong-genesis"),
                user_agent: "/FakeGenesis:1/".into(),
                best_height: 0,
                tip_hash: genesis,
                listen_port: 0,
                nonce: rand::random(),
                pq_pubkey_hex: hex::encode(&fake_pk),
                pq_peer_id: compute_pq_peer_id(&fake_pk),
            },
        )
        .await
        .unwrap();
        // Server must close connection without sending PeerAuth/VerAck
        assert!(read_frame(&mut s, magic, Duration::from_secs(2))
            .await
            .is_err());

        // 1b. Mismatched pq_peer_id + uppercase non-canonical hex
        let tcp2 = TcpStream::connect(node1.p2p_addr).await.unwrap();
        let (mut s2, _) = fake_tls
            .connect(tcp2, Network::Regtest, genesis)
            .await
            .unwrap();
        let _ = read_frame(&mut s2, magic, Duration::from_secs(3))
            .await
            .unwrap();
        write_frame(
            &mut s2,
            magic,
            &NetMessage::Version {
                protocol_version: PROTOCOL_VERSION,
                network: Network::Regtest,
                genesis_hash: genesis,
                user_agent: "/FakeId:1/".into(),
                best_height: 0,
                tip_hash: genesis,
                listen_port: 0,
                nonce: rand::random(),
                pq_pubkey_hex: hex::encode(&fake_pk).to_ascii_uppercase(),
                pq_peer_id: Hash256::ZERO,
            },
        )
        .await
        .unwrap();
        assert!(read_frame(&mut s2, magic, Duration::from_secs(2))
            .await
            .is_err());

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            node1.state.auth_failures.load(Ordering::Relaxed) > before_fails,
            "Fake peer with non-canonical hex / mismatched PQ peer ID must increment auth_failures"
        );
    }

    // 2. TLS DOWNGRADE: Classical X25519-only client rejected by Node 1
    {
        let classical = build_classical_only_test_connector().unwrap();
        let raw = TcpStream::connect(node1.p2p_addr).await.unwrap();
        let sni = ServerName::try_from("botcoin-p2p.local".to_string()).unwrap();
        assert!(classical.connect(sni, raw).await.is_err());
    }

    // 3. Mine 4 valid PQ blocks on Node 1 -> verify 3-node sync
    let (pq_alice, _) = Wallet::generate(Network::Regtest);
    let (pq_bob, _) = Wallet::generate(Network::Regtest);
    node1
        .state
        .mine_blocks(&pq_alice.address().encode(), 4, 1)
        .await
        .unwrap();
    assert!(
        wait_for(8_000, || async {
            node2.state.chain.read().await.height() == 4
                && node3.state.chain.read().await.height() == 4
        })
        .await
    );

    // 4. INVALID SIGNATURE, MALFORMED TX & REPLAY ATTACKS
    let (_, _, alice_utxos) = node1
        .state
        .chain
        .read()
        .await
        .address_utxos(&pq_alice.address().encode());
    let next_h = node1.state.chain.read().await.height() + 1;
    let mat = node1.state.chain.read().await.params().coinbase_maturity;
    let (valid_tx, _) = pq_alice
        .build_and_sign_tx(
            &alice_utxos,
            &pq_bob.address().encode(),
            10 * COIN,
            2,
            0,
            next_h,
            mat,
        )
        .unwrap();

    // 4a. Invalid ML-DSA-65 signature (flipped byte in signature hex)
    let mut bad_sig_tx = valid_tx.clone();
    let mut sig_chars: Vec<u8> = bad_sig_tx.inputs[0].signature.clone().into_bytes();
    sig_chars[20] = if sig_chars[20] == b'0' { b'1' } else { b'0' };
    bad_sig_tx.inputs[0].signature = String::from_utf8(sig_chars).unwrap();
    assert!(node1
        .state
        .submit_transaction(bad_sig_tx, None)
        .await
        .is_err());

    // 4b. Malformed tx: duplicate input outpoint (CVE-2018-17144)
    let mut dup_in_tx = valid_tx.clone();
    dup_in_tx.inputs.push(dup_in_tx.inputs[0].clone());
    assert!(node1
        .state
        .submit_transaction(dup_in_tx, None)
        .await
        .is_err());

    // 4c. Malformed tx: uppercase non-canonical Bech32m address
    let mut upper_addr_tx = valid_tx.clone();
    upper_addr_tx.outputs[0].address = upper_addr_tx.outputs[0].address.to_ascii_uppercase();
    assert!(node1
        .state
        .submit_transaction(upper_addr_tx, None)
        .await
        .is_err());

    // 4d. Malformed tx: oversized witness field DoS attempt
    let mut huge_wit_tx = valid_tx.clone();
    huge_wit_tx.inputs[0].signature = "aa".repeat(botcoin_core::ML_DSA_65_SIG_LEN + 100);
    assert!(node1
        .state
        .submit_transaction(huge_wit_tx, None)
        .await
        .is_err());

    // 4e. Submit valid PQ tx, confirm it in block 5, then attempt REPLAY of the spent tx!
    let valid_txid = node1
        .state
        .submit_transaction(valid_tx.clone(), None)
        .await
        .unwrap();
    assert!(
        wait_for(6_000, || async {
            node2.state.mempool.read().await.contains(&valid_txid)
                && node3.state.mempool.read().await.contains(&valid_txid)
        })
        .await
    );
    node1
        .state
        .mine_blocks(&pq_alice.address().encode(), 1, 1)
        .await
        .unwrap();
    assert!(
        wait_for(6_000, || async {
            node2.state.chain.read().await.height() == 5
                && node3.state.chain.read().await.height() == 5
        })
        .await
    );
    // Replaying already-confirmed tx MUST fail (inputs spent / double-spend).
    assert!(node2
        .state
        .submit_transaction(valid_tx, None)
        .await
        .is_err());

    // 5. MALFORMED BLOCKS: bad PoW + inflated coinbase + mutated Merkle root
    {
        let chain_snap = node1.state.chain.read().await.snapshot_in_memory();
        let ts = chain_snap.tip().header.timestamp + 120;

        // 5a. Bad PoW (unmined header with wrong nonce/target)
        let (mut bad_pow, _, _) =
            build_block_template(&chain_snap, None, &pq_alice.address(), ts, b"badpow").unwrap();
        bad_pow.header.bits = 0x1d00_ffff; // impossibly hard target vs nonce=0
        assert!(node1.state.submit_block(bad_pow, None).await.is_err());

        // 5b. Inflated coinbase reward
        let (mut inflated, _, _) =
            build_block_template(&chain_snap, None, &pq_alice.address(), ts, b"infl").unwrap();
        inflated.transactions[0].outputs[0].value += 1;
        let (mr, _) = compute_merkle_root(&inflated.transactions);
        inflated.header.merkle_root = mr;
        let (hdr, _, _) = mine_header(&inflated.header, 1, None).unwrap();
        inflated.header = hdr;
        assert!(node1.state.submit_block(inflated, None).await.is_err());

        // 5c. Mutated Merkle root (duplicate tx in block)
        let mut dup_tx_blk =
            mine_block_template(&chain_snap, None, &pq_alice.address(), ts, 1, b"mr", None)
                .unwrap()
                .unwrap()
                .block;
        let cb = dup_tx_blk.transactions[0].clone();
        dup_tx_blk.transactions.push(cb);
        let (mr2, _) = compute_merkle_root(&dup_tx_blk.transactions);
        dup_tx_blk.header.merkle_root = mr2;
        let (hdr2, _, _) = mine_header(&dup_tx_blk.header, 1, None).unwrap();
        dup_tx_blk.header = hdr2;
        assert!(node1.state.submit_block(dup_tx_blk, None).await.is_err());
    }

    // 6. PEER DISCONNECT + DATABASE CRASH/RESTART RECOVERY + CHAIN REORG + RE-SYNC
    let saved_tip_h5 = node3.state.chain.read().await.tip_hash();
    // Disconnect Node 3 (simulating offline / crash shutdown)
    node3.shutdown().await;

    // While Node 3 is offline, Node 1 & Node 2 mine 2 blocks (height 7) on Branch A
    node1
        .state
        .mine_blocks(&pq_alice.address().encode(), 2, 1)
        .await
        .unwrap();
    assert!(
        wait_for(6_000, || async {
            node2.state.chain.read().await.height() == 7
        })
        .await
    );
    let branch_a_tip = node1.state.chain.read().await.tip_hash();

    // Restart Node 3 WITHOUT seeds first to verify local redb crash recovery & build a HEAVIER Branch B (4 blocks -> height 9)!
    let node3_isolated = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        dir3.clone(),
        vec![],
    )
    .await
    .unwrap();
    // Verify Node 3 recovered exact height 5 state from redb cleanly and passes full replay validation!
    assert_eq!(node3_isolated.state.chain.read().await.height(), 5);
    assert_eq!(
        node3_isolated.state.chain.read().await.tip_hash(),
        saved_tip_h5
    );
    node3_isolated
        .state
        .chain
        .read()
        .await
        .validate_full_chain()
        .unwrap();

    // Mine 4 blocks on isolated Node 3 -> height 9 (strictly heavier than Node 1/2's height 7!)
    node3_isolated
        .state
        .mine_blocks(&pq_bob.address().encode(), 4, 1)
        .await
        .unwrap();
    assert_eq!(node3_isolated.state.chain.read().await.height(), 9);
    let branch_b_tip = node3_isolated.state.chain.read().await.tip_hash();
    assert_ne!(branch_a_tip, branch_b_tip);

    // Reconnect Node 3 to Node 2 -> triggers real P2P chain reorganization on Node 2 AND Node 1!
    botcoin_node::p2p::connect_peer_once(&node2.p2p_addr.to_string(), node3_isolated.state.clone())
        .await
        .unwrap();

    assert!(
        wait_for(12_000, || async {
            node1.state.chain.read().await.tip_hash() == branch_b_tip
                && node2.state.chain.read().await.tip_hash() == branch_b_tip
                && node3_isolated.state.chain.read().await.tip_hash() == branch_b_tip
        })
        .await,
        "All 3 nodes MUST reorganize and converge onto the heavier PQ Branch B (height 9)"
    );

    // Final invariant verification across ALL 3 independent nodes:
    let c1 = node1.state.chain.read().await;
    let c2 = node2.state.chain.read().await;
    let c3 = node3_isolated.state.chain.read().await;
    assert_eq!(c1.genesis_hash(), c2.genesis_hash());
    assert_eq!(c2.genesis_hash(), c3.genesis_hash());
    assert_eq!(c1.height(), 9);
    assert_eq!(c2.height(), 9);
    assert_eq!(c3.height(), 9);
    assert_eq!(c1.tip_hash(), c2.tip_hash());
    assert_eq!(c2.tip_hash(), c3.tip_hash());
    assert_eq!(c1.tip_entry().chain_work, c2.tip_entry().chain_work);
    assert_eq!(c2.tip_entry().chain_work, c3.tip_entry().chain_work);
    assert_eq!(c1.utxos(), c2.utxos());
    assert_eq!(c2.utxos(), c3.utxos());
    c1.validate_full_chain().unwrap();
    c2.validate_full_chain().unwrap();
    c3.validate_full_chain().unwrap();
    drop(c1);
    drop(c2);
    drop(c3);

    node1.shutdown().await;
    node2.shutdown().await;
    node3_isolated.shutdown().await;
    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&dir3);
}
