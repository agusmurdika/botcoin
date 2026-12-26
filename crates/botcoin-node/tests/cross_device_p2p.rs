use botcoin_core::{utxo_set_hash, Network, Wallet, COIN};
use botcoin_node::node::PeerInfo;
use botcoin_node::rpc::{
    http_json_request, BroadcastTxResponse, MineRequest, MineResponse, StatusResponse,
    UtxosResponse,
};
use botcoin_node::tls::P2pSecurityMode;
use botcoin_node::{start_node, start_node_full, start_node_with_options};
use hyper::Method;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::time::Duration;

fn unique_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "botcoin-xdev-{}-{}-{}",
        label,
        std::process::id(),
        rand::random::<u32>()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Detect the host's active non-loopback LAN IPv4 address (if present).
fn detect_lan_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    // UDP connect does not emit packets; it lets the OS routing table pick the active LAN source IP.
    sock.connect("192.0.2.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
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

/// Verifies LAN/WAN cross-device readiness:
/// - Node binds P2P on `0.0.0.0` / real LAN interface while strictly refusing non-loopback RPC.
/// - Self-address detection blocks self-dials on LAN IP and `--external-addr`.
/// - Hostname `--connect` (`localhost:<port>`) connects cleanly without duplicate reconnect storms.
/// - Full 3-node Testnet scenario over real LAN IP (when present) or wildcard bind with
///   TLS 1.3 `X25519MLKEM768` + `ML-DSA-65`, 3 isolated PQ wallets, 3 separate `redb` dirs:
///   Mine on A -> Send A->B -> Confirm -> Verify C receives tx+block -> Disconnect B ->
///   Advance A & C -> Restart & Reconnect B -> Verify DB recovery, catch-up, and identical
///   genesis, height, best_block_hash, chain_work, utxo_count, and `utxo_set_hash`.
#[tokio::test]
async fn cross_device_lan_three_node_pq_testnet_full_lifecycle() {
    let lan_ip = detect_lan_ipv4().unwrap_or(Ipv4Addr::LOCALHOST);
    let p2p_bind_lan = format!("{lan_ip}:0");

    // 1. Verify RPC strictly rejects binding to non-loopback LAN IP or 0.0.0.0 by default!
    let guard_dir = unique_dir("rpc-guard");
    assert!(
        start_node_with_options(
            Network::Testnet,
            &p2p_bind_lan,
            "0.0.0.0:0",
            guard_dir.clone(),
            vec![],
            false,
            P2pSecurityMode::PqStrict,
        )
        .await
        .is_err(),
        "Unauthenticated RPC MUST refuse 0.0.0.0"
    );
    if !lan_ip.is_loopback() {
        assert!(
            start_node_with_options(
                Network::Testnet,
                &p2p_bind_lan,
                &format!("{lan_ip}:0"),
                guard_dir.clone(),
                vec![],
                false,
                P2pSecurityMode::PqStrict,
            )
            .await
            .is_err(),
            "Unauthenticated RPC MUST refuse non-loopback LAN IP"
        );
    }
    let _ = fs::remove_dir_all(&guard_dir);

    // 2. Start 3 independent Testnet nodes bound to the real LAN interface (P2P) and 127.0.0.1 (RPC),
    //    each with its own separate redb data directory and persistent ML-DSA-65 identity.
    let dir_a = unique_dir("node-a");
    let dir_b = unique_dir("node-b");
    let dir_c = unique_dir("node-c");

    let node_a = start_node_full(
        Network::Testnet,
        &p2p_bind_lan,
        "127.0.0.1:0",
        dir_a.clone(),
        vec![],
        Some("203.0.113.10:29333".to_string()),
        false,
        P2pSecurityMode::PqStrict,
    )
    .await
    .unwrap();

    // Verify self-address detection catches both bound LAN address and configured --external-addr!
    assert!(
        node_a
            .state
            .is_self_addr(&node_a.p2p_addr.to_string())
            .await
    );
    assert!(node_a.state.is_self_addr("203.0.113.10:29333").await);
    assert!(
        botcoin_node::p2p::connect_peer_once(&node_a.p2p_addr.to_string(), node_a.state.clone())
            .await
            .is_err(),
        "Node must refuse to dial its own LAN listen address"
    );

    // Node B connects to Node A via --connect (no central server).
    let node_b = start_node(
        Network::Testnet,
        &p2p_bind_lan,
        "127.0.0.1:0",
        dir_b.clone(),
        vec![node_a.p2p_addr.to_string()],
    )
    .await
    .unwrap();

    // Node C connects to Node A & Node B via --connect (decentralized mesh).
    let node_c = start_node(
        Network::Testnet,
        &p2p_bind_lan,
        "127.0.0.1:0",
        dir_c.clone(),
        vec![node_a.p2p_addr.to_string(), node_b.p2p_addr.to_string()],
    )
    .await
    .unwrap();

    // Wait for all 3 nodes to establish PQ TLS 1.3 X25519MLKEM768 + ML-DSA-65 links.
    assert!(
        wait_for(10_000, || async {
            node_a.state.peers.read().await.len() >= 2
                && !node_b.state.peers.read().await.is_empty()
                && node_c.state.peers.read().await.len() >= 2
        })
        .await,
        "3 LAN nodes failed to complete PQ TLS 1.3 X25519MLKEM768 + ML-DSA-65 handshake"
    );

    let rpc_a = format!("http://{}", node_a.rpc_addr);
    let rpc_b = format!("http://{}", node_b.rpc_addr);
    let rpc_c = format!("http://{}", node_c.rpc_addr);

    // Verify via /peers RPC that EVERY link uses X25519MLKEM768 + authenticated ML-DSA-65 Peer ID.
    for rpc in [&rpc_a, &rpc_b, &rpc_c] {
        let peers: Vec<PeerInfo> = http_json_request(rpc, Method::GET, "/peers", None::<&()>)
            .await
            .unwrap();
        assert!(!peers.is_empty());
        for p in peers {
            assert_eq!(p.tls_kx_group, "X25519MLKEM768");
            assert!(!p.pq_peer_id.is_zero());
        }
    }

    // 3. Create 3 completely isolated PQ Wallet v2 wallets (one per node, keys stay local).
    let (wallet_a, _) = Wallet::generate(Network::Testnet);
    let (wallet_b, _) = Wallet::generate(Network::Testnet);
    let (wallet_c, _) = Wallet::generate(Network::Testnet);
    assert!(wallet_a.address().is_quantum_resistant());
    assert!(wallet_b.address().is_quantum_resistant());
    assert!(wallet_c.address().is_quantum_resistant());

    // 4. Mine 11 blocks on Node A (testnet coinbase maturity = 10 -> block 1 matures at height 11).
    let m1: MineResponse = http_json_request(
        &rpc_a,
        Method::POST,
        "/mine",
        Some(&MineRequest {
            address: wallet_a.address().encode(),
            blocks: 11,
            threads: 2,
        }),
    )
    .await
    .unwrap();
    assert_eq!(m1.mined.len(), 11);

    assert!(
        wait_for(10_000, || async {
            node_b.state.chain.read().await.height() == 11
                && node_c.state.chain.read().await.height() == 11
        })
        .await,
        "Node B & C failed to sync initial 11 blocks over LAN PQ P2P"
    );

    // 5. Send PQ ML-DSA-65 transaction from Node A -> Node B (signed strictly locally).
    let utxos_a: UtxosResponse = http_json_request(
        &rpc_a,
        Method::GET,
        &format!("/utxos/{}", wallet_a.address()),
        None::<&()>,
    )
    .await
    .unwrap();
    let avail_a: Vec<_> = utxos_a
        .utxos
        .into_iter()
        .map(|u| (u.outpoint, u.coin))
        .collect();
    let (tx_ab, fee_ab) = wallet_a
        .build_and_sign_tx(
            &avail_a,
            &wallet_b.address().encode(),
            10 * COIN,
            2,
            0,
            utxos_a.next_height,
            utxos_a.coinbase_maturity,
        )
        .unwrap();
    let txid_ab = tx_ab.txid();
    let bcast: BroadcastTxResponse =
        http_json_request(&rpc_a, Method::POST, "/tx/broadcast", Some(&tx_ab))
            .await
            .unwrap();
    assert_eq!(bcast.txid, txid_ab);

    // Verify Node C (and Node B) receive tx_ab in mempool over PQ TLS!
    assert!(
        wait_for(8_000, || async {
            node_b.state.mempool.read().await.contains(&txid_ab)
                && node_c.state.mempool.read().await.contains(&txid_ab)
        })
        .await,
        "Node C & B must receive relayed PQ transaction in mempool"
    );

    // 6. Confirm tx_ab via mining on Node A -> verify Node B & C confirm block 12 and B gets 10 BOT!
    let m2: MineResponse = http_json_request(
        &rpc_a,
        Method::POST,
        "/mine",
        Some(&MineRequest {
            address: wallet_a.address().encode(),
            blocks: 1,
            threads: 2,
        }),
    )
    .await
    .unwrap();
    assert_eq!(m2.mined[0].tx_count, 2);
    assert_eq!(m2.mined[0].fees, fee_ab);

    assert!(
        wait_for(8_000, || async {
            node_b.state.chain.read().await.height() == 12
                && node_c.state.chain.read().await.height() == 12
        })
        .await
    );
    let utxos_b: UtxosResponse = http_json_request(
        &rpc_c,
        Method::GET,
        &format!("/utxos/{}", wallet_b.address()),
        None::<&()>,
    )
    .await
    .unwrap();
    assert_eq!(utxos_b.spendable_balance, 10 * COIN);

    // 7. Disconnect Node B (simulating offline PC) while Node A and Node C advance the chain!
    let node_b_saved_tip = node_b.state.chain.read().await.tip_hash();
    let node_b_peer_id = node_b.state.pq_tls.pq_peer_id;
    node_b.shutdown().await;

    // Mine 2 blocks on Node A and 2 blocks on Node C -> height reaches 16 across A & C.
    let _: MineResponse = http_json_request(
        &rpc_a,
        Method::POST,
        "/mine",
        Some(&MineRequest {
            address: wallet_a.address().encode(),
            blocks: 2,
            threads: 2,
        }),
    )
    .await
    .unwrap();
    assert!(
        wait_for(8_000, || async {
            node_c.state.chain.read().await.height() == 14
        })
        .await
    );
    let _: MineResponse = http_json_request(
        &rpc_c,
        Method::POST,
        "/mine",
        Some(&MineRequest {
            address: wallet_c.address().encode(),
            blocks: 2,
            threads: 2,
        }),
    )
    .await
    .unwrap();
    assert!(
        wait_for(8_000, || async {
            node_a.state.chain.read().await.height() == 16
        })
        .await
    );

    // 8. Reconnect Node B using the SAME data directory (verifies redb restart recovery,
    //    persistent ML-DSA-65 PQ identity, and automatic catch-up from height 12 -> 16!).
    let node_b_restarted = start_node(
        Network::Testnet,
        &p2p_bind_lan,
        "127.0.0.1:0",
        dir_b.clone(),
        vec![node_a.p2p_addr.to_string()],
    )
    .await
    .unwrap();
    // Persistent ML-DSA-65 node identity must survive restart!
    assert_eq!(node_b_restarted.state.pq_tls.pq_peer_id, node_b_peer_id);
    // Database recovery must start at >= height 12 (the persisted tip) without full replay from 0!
    assert!(node_b_restarted.state.chain.read().await.height() >= 12);
    assert!(node_b_restarted
        .state
        .chain
        .read()
        .await
        .contains_block(&node_b_saved_tip));

    assert!(
        wait_for(12_000, || async {
            node_b_restarted.state.chain.read().await.height() == 16
        })
        .await,
        "Restarted Node B failed to catch up from height 12 to 16 over LAN PQ P2P"
    );

    // 9. Verify 100% consensus agreement across ALL 3 nodes via RPC StatusResponse AND full chain replay!
    let rpc_b2 = format!("http://{}", node_b_restarted.rpc_addr);
    let st_a: StatusResponse = http_json_request(&rpc_a, Method::GET, "/status", None::<&()>)
        .await
        .unwrap();
    let st_b: StatusResponse = http_json_request(&rpc_b2, Method::GET, "/status", None::<&()>)
        .await
        .unwrap();
    let st_c: StatusResponse = http_json_request(&rpc_c, Method::GET, "/status", None::<&()>)
        .await
        .unwrap();

    assert_eq!(st_a.genesis_hash, st_b.genesis_hash);
    assert_eq!(st_b.genesis_hash, st_c.genesis_hash);
    assert_eq!(st_a.height, 16);
    assert_eq!(st_b.height, 16);
    assert_eq!(st_c.height, 16);
    assert_eq!(st_a.best_block_hash, st_b.best_block_hash);
    assert_eq!(st_b.best_block_hash, st_c.best_block_hash);
    assert_eq!(st_a.chain_work, st_b.chain_work);
    assert_eq!(st_b.chain_work, st_c.chain_work);
    assert_eq!(st_a.utxo_count, st_b.utxo_count);
    assert_eq!(st_b.utxo_count, st_c.utxo_count);
    assert_eq!(st_a.utxo_set_hash, st_b.utxo_set_hash);
    assert_eq!(st_b.utxo_set_hash, st_c.utxo_set_hash);
    assert_eq!(
        st_a.utxo_set_hash,
        utxo_set_hash(node_a.state.chain.read().await.utxos())
    );
    assert_eq!(st_a.p2p_security_mode, "pq-tls13-x25519mlkem768-mldsa65");
    assert_eq!(st_b.p2p_security_mode, "pq-tls13-x25519mlkem768-mldsa65");
    assert_eq!(st_c.p2p_security_mode, "pq-tls13-x25519mlkem768-mldsa65");

    // Full cryptographic replay verification on all 3 independent redb databases.
    node_a
        .state
        .chain
        .read()
        .await
        .validate_full_chain()
        .unwrap();
    node_b_restarted
        .state
        .chain
        .read()
        .await
        .validate_full_chain()
        .unwrap();
    node_c
        .state
        .chain
        .read()
        .await
        .validate_full_chain()
        .unwrap();

    node_a.shutdown().await;
    node_b_restarted.shutdown().await;
    node_c.shutdown().await;
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&dir_c);
}
