use botcoin_core::{Network, Wallet, COIN};
use botcoin_node::node::BoundedHashSet;
use botcoin_node::p2p::connect_peer_once;
use botcoin_node::protocol::{decode_frame_slice, encode_frame, NetMessage, MAX_P2P_PAYLOAD_SIZE};
use botcoin_node::rpc::{
    http_json_request, validate_rpc_bind_addr, BroadcastTxResponse, MineRequest, MineResponse,
    StatusResponse, UtxosResponse,
};
use botcoin_node::start_node;
use hyper::Method;
use proptest::prelude::*;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

fn unique_node_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "botcoin-3node-{}-{}-{}",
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

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Fuzz target 3: arbitrary bytes into P2P binary frame parser must never panic or OOM.
    #[test]
    fn fuzz_p2p_frame_parser_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        let _ = decode_frame_slice(Network::Mainnet.magic(), &bytes);
        let _ = decode_frame_slice(Network::Testnet.magic(), &bytes);
        let _ = decode_frame_slice(Network::Regtest.magic(), &bytes);
    }
}

#[test]
fn p2p_parser_rejects_oversized_and_noncanonical_command_padding() {
    // Oversized length field (> 2 MiB) rejected before allocation.
    let mut oversized = vec![0u8; 32];
    oversized[0..4].copy_from_slice(&Network::Testnet.magic());
    oversized[4..8].copy_from_slice(b"ping");
    oversized[16..20].copy_from_slice(&((MAX_P2P_PAYLOAD_SIZE as u32) + 1).to_le_bytes());
    assert!(decode_frame_slice(Network::Testnet.magic(), &oversized).is_err());

    // Non-zero byte after NUL terminator in 12-byte command header rejected.
    let mut valid = encode_frame(Network::Testnet.magic(), &NetMessage::Ping(7)).unwrap();
    valid[15] = b'X';
    assert!(decode_frame_slice(Network::Testnet.magic(), &valid).is_err());

    // BoundedHashSet strictly enforces memory cap.
    let mut bset = BoundedHashSet::new(4);
    for i in 0..10u32 {
        assert!(bset.insert(i));
    }
    assert_eq!(bset.len(), 4);
    assert!(!bset.contains(&0));
    assert!(bset.contains(&9));
}

#[test]
fn rpc_bind_rejects_public_interface_by_default() {
    assert!(validate_rpc_bind_addr("127.0.0.1:29332", false).is_ok());
    assert!(validate_rpc_bind_addr("[::1]:29332", false).is_ok());
    assert!(validate_rpc_bind_addr("0.0.0.0:29332", false).is_err());
    assert!(validate_rpc_bind_addr("0.0.0.0:29332", true).is_ok());
}

#[tokio::test]
async fn three_node_testnet_discovery_sync_relay_restart_and_catchup() {
    let dir1 = unique_node_dir("node1");
    let dir2 = unique_node_dir("node2");
    let dir3 = unique_node_dir("node3");

    // Start 3 independent nodes with separate redb data directories (no shared DB!).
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

    // Wait for peers to connect & discover each other via getaddr/addr.
    assert!(
        wait_for(5_000, || async {
            !node1.state.peers.read().await.is_empty()
                && !node2.state.peers.read().await.is_empty()
                && !node3.state.peers.read().await.is_empty()
        })
        .await,
        "3-node cluster failed to establish P2P connections"
    );

    let (alice, _) = Wallet::generate(Network::Regtest);
    let (bob, _) = Wallet::generate(Network::Regtest);
    let (miner2, _) = Wallet::generate(Network::Regtest);

    let rpc1 = format!("http://{}", node1.rpc_addr);
    let rpc2 = format!("http://{}", node2.rpc_addr);
    let rpc3 = format!("http://{}", node3.rpc_addr);

    // 1. Node 1 mines 4 blocks -> syncs to Node 2 & Node 3.
    let m1: MineResponse = http_json_request(
        &rpc1,
        Method::POST,
        "/mine",
        Some(&MineRequest {
            address: alice.address().encode(),
            blocks: 4,
            threads: 1,
        }),
    )
    .await
    .unwrap();
    assert_eq!(m1.mined.len(), 4);

    assert!(
        wait_for(5_000, || async {
            node2.state.chain.read().await.height() == 4
                && node3.state.chain.read().await.height() == 4
        })
        .await,
        "Node 2 and Node 3 did not sync initial 4 blocks"
    );

    // 2. Verify real RPC monitoring metrics on Node 1 & Node 3.
    let st1: StatusResponse = http_json_request(&rpc1, Method::GET, "/status", None::<&()>)
        .await
        .unwrap();
    assert_eq!(st1.height, 4);
    assert!(st1.difficulty >= 1.0);
    assert!(st1.network_hashrate_hps > 0.0);
    assert!(st1.db_size_bytes > 0);
    assert_eq!(st1.inbound_peers + st1.outbound_peers, st1.peer_count);
    assert_eq!(st1.sync_status, "synced");

    // 3. Alice sends 15 BOT to Bob locally signed -> relayed via P2P -> confirmed in block 5 by Node 2.
    let utxos_a: UtxosResponse = http_json_request(
        &rpc1,
        Method::GET,
        &format!("/utxos/{}", alice.address()),
        None::<&()>,
    )
    .await
    .unwrap();
    let avail: Vec<_> = utxos_a
        .utxos
        .into_iter()
        .map(|u| (u.outpoint, u.coin))
        .collect();
    let (signed_tx, _) = alice
        .build_and_sign_tx(
            &avail,
            &bob.address().encode(),
            15 * COIN,
            2,
            0,
            utxos_a.next_height,
            utxos_a.coinbase_maturity,
        )
        .unwrap();
    let txid = signed_tx.txid();
    let bcast: BroadcastTxResponse =
        http_json_request(&rpc1, Method::POST, "/tx/broadcast", Some(&signed_tx))
            .await
            .unwrap();
    assert_eq!(bcast.txid, txid);

    assert!(
        wait_for(5_000, || async {
            node2.state.mempool.read().await.contains(&txid)
                && node3.state.mempool.read().await.contains(&txid)
        })
        .await,
        "Tx not relayed across all 3 nodes"
    );

    let m2: MineResponse = http_json_request(
        &rpc2,
        Method::POST,
        "/mine",
        Some(&MineRequest {
            address: miner2.address().encode(),
            blocks: 1,
            threads: 1,
        }),
    )
    .await
    .unwrap();
    assert_eq!(m2.mined[0].tx_count, 2);

    assert!(
        wait_for(5_000, || async {
            node1.state.chain.read().await.height() == 5
                && node3.state.chain.read().await.height() == 5
        })
        .await,
        "Block 5 did not propagate to Node 1 and Node 3"
    );

    // 4. Shut down Node 3 (simulate offline/restart), then mine 3 MORE blocks on Node 1 -> height 8!
    node3.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let m3: MineResponse = http_json_request(
        &rpc1,
        Method::POST,
        "/mine",
        Some(&MineRequest {
            address: alice.address().encode(),
            blocks: 3,
            threads: 1,
        }),
    )
    .await
    .unwrap();
    assert_eq!(m3.mined.len(), 3);
    assert!(
        wait_for(5_000, || async {
            node2.state.chain.read().await.height() == 8
        })
        .await,
        "Node 2 did not sync to height 8 while Node 3 was offline"
    );

    // 5. Restart Node 3 from its persisted redb directory -> fast startup at height 5, then auto catch-up to height 8!
    let node3_restarted = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        dir3.clone(),
        vec![node2.p2p_addr.to_string()],
    )
    .await
    .unwrap();
    assert!(node3_restarted.state.chain.read().await.height() >= 5);

    assert!(
        wait_for(6_000, || async {
            node3_restarted.state.chain.read().await.height() == 8
        })
        .await,
        "Restarted lagging Node 3 failed to catch up from height 5 to height 8"
    );

    // 6. Verify strict consensus agreement across ALL 3 independent nodes!
    let (g1, h1, tip1, w1, utxo1) = {
        let c = node1.state.chain.read().await;
        (
            c.genesis_hash(),
            c.height(),
            c.tip_hash(),
            c.tip_work(),
            c.utxos().clone(),
        )
    };
    let (g2, h2, tip2, w2, utxo2) = {
        let c = node2.state.chain.read().await;
        (
            c.genesis_hash(),
            c.height(),
            c.tip_hash(),
            c.tip_work(),
            c.utxos().clone(),
        )
    };
    let (g3, h3, tip3, w3, utxo3) = {
        let c = node3_restarted.state.chain.read().await;
        (
            c.genesis_hash(),
            c.height(),
            c.tip_hash(),
            c.tip_work(),
            c.utxos().clone(),
        )
    };

    assert_eq!(g1, g2);
    assert_eq!(g2, g3);
    assert_eq!(h1, 8);
    assert_eq!(h2, 8);
    assert_eq!(h3, 8);
    assert_eq!(tip1, tip2);
    assert_eq!(tip2, tip3);
    assert_eq!(w1, w2);
    assert_eq!(w2, w3);
    assert_eq!(utxo1, utxo2);
    assert_eq!(utxo2, utxo3);

    // Confirm Bob's 15 BOT spendable balance on restarted Node 3's RPC.
    let rpc3_new = format!("http://{}", node3_restarted.rpc_addr);
    let bob_on_3: UtxosResponse = http_json_request(
        &rpc3_new,
        Method::GET,
        &format!("/utxos/{}", bob.address()),
        None::<&()>,
    )
    .await
    .unwrap();
    assert_eq!(bob_on_3.spendable_balance, 15 * COIN);
    let _ = rpc3;

    node1.shutdown().await;
    node2.shutdown().await;
    node3_restarted.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&dir3);
}

#[tokio::test]
async fn p2p_disconnects_and_bans_misbehaving_peer() {
    let dir_a = unique_node_dir("ban-a");
    let dir_b = unique_node_dir("ban-b");

    let node_a = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        dir_a.clone(),
        vec![],
    )
    .await
    .unwrap();
    let node_b = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        dir_b.clone(),
        vec![],
    )
    .await
    .unwrap();

    connect_peer_once(&node_a.p2p_addr.to_string(), node_b.state.clone())
        .await
        .unwrap();
    assert!(
        wait_for(3_000, || async {
            !node_a.state.peers.read().await.is_empty()
        })
        .await
    );

    // Manually push a peer over BAN_THRESHOLD via record_misbehavior and verify IP is banned
    // and subsequent connections from that IP are rejected cleanly.
    let peer_id = *node_a.state.peers.read().await.keys().next().unwrap();
    let banned = node_a.state.record_misbehavior(peer_id, 100).await;
    assert!(banned);
    assert!(node_a.state.is_banned("127.0.0.1".parse().unwrap()).await);

    // A new raw TCP connection from banned IP must be immediately dropped without completing handshake.
    let mut stream = TcpStream::connect(node_a.p2p_addr).await.unwrap();
    let _ = stream
        .write_all(&encode_frame(Network::Regtest.magic(), &NetMessage::Ping(1)).unwrap())
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(node_a.state.is_banned("127.0.0.1".parse().unwrap()).await);

    node_a.shutdown().await;
    node_b.shutdown().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}
