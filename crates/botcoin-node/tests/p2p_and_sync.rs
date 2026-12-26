use botcoin_core::{Network, Wallet, COIN};
use botcoin_node::p2p::connect_peer_once;
use botcoin_node::protocol::{encode_frame, read_frame, NetMessage, FRAME_HEADER_SIZE};
use botcoin_node::rpc::{
    http_json_request, BroadcastTxResponse, MineRequest, MineResponse, StatusResponse,
    UtxosResponse,
};
use botcoin_node::start_node;
use hyper::Method;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

fn temp_data_path(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "botcoin-it-{}-{}-{}",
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
async fn p2p_frame_rejects_bitcoin_magic_and_bad_checksum() {
    let msg = NetMessage::Ping(42);
    let mut frame = encode_frame(Network::Testnet.magic(), &msg).unwrap();

    // Valid read succeeds.
    let mut slice = frame.as_slice();
    let decoded = read_frame(&mut slice, Network::Testnet.magic(), Duration::from_secs(1))
        .await
        .unwrap();
    assert!(matches!(decoded, NetMessage::Ping(42)));

    // Bitcoin mainnet magic rejected!
    let mut btc_frame = frame.clone();
    btc_frame[0..4].copy_from_slice(&[0xf9, 0xbe, 0xb4, 0xd9]);
    let mut btc_slice = btc_frame.as_slice();
    assert!(read_frame(
        &mut btc_slice,
        Network::Mainnet.magic(),
        Duration::from_secs(1)
    )
    .await
    .is_err());

    // Corrupted checksum rejected!
    frame[FRAME_HEADER_SIZE - 1] ^= 0xff;
    let mut bad_slice = frame.as_slice();
    assert!(read_frame(
        &mut bad_slice,
        Network::Testnet.magic(),
        Duration::from_secs(1)
    )
    .await
    .is_err());
}

#[tokio::test]
async fn multi_node_p2p_sync_tx_relay_and_block_propagation() {
    let path_a = temp_data_path("node-a");
    let path_b = temp_data_path("node-b");
    let path_c = temp_data_path("node-c");

    // Start 3 independent BotCoin Regtest nodes on ephemeral localhost ports.
    let node_a = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        path_a.clone(),
        vec![],
    )
    .await
    .unwrap();
    let node_b = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        path_b.clone(),
        vec![],
    )
    .await
    .unwrap();
    let node_c = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        path_c.clone(),
        vec![],
    )
    .await
    .unwrap();

    let (wallet_a, _) = Wallet::generate(Network::Regtest);
    let (wallet_b, _) = Wallet::generate(Network::Regtest);
    let (miner_b, _) = Wallet::generate(Network::Regtest);

    // 1. Node A mines 4 blocks via HTTP RPC.
    let rpc_a = format!("http://{}", node_a.rpc_addr);
    let rpc_b = format!("http://{}", node_b.rpc_addr);
    let rpc_c = format!("http://{}", node_c.rpc_addr);

    let mine_resp: MineResponse = http_json_request(
        &rpc_a,
        Method::POST,
        "/mine",
        Some(&MineRequest {
            address: wallet_a.address().encode(),
            blocks: 4,
            threads: 1,
        }),
    )
    .await
    .unwrap();
    assert_eq!(mine_resp.mined.len(), 4);

    // 2. Connect Node B -> Node A and Node C -> Node B; verify headers-first P2P sync!
    connect_peer_once(&node_a.p2p_addr.to_string(), node_b.state.clone())
        .await
        .unwrap();
    assert!(
        wait_for(5_000, || async {
            node_b.state.chain.read().await.height() == 4
        })
        .await,
        "Node B failed to sync to height 4"
    );

    connect_peer_once(&node_b.p2p_addr.to_string(), node_c.state.clone())
        .await
        .unwrap();
    assert!(
        wait_for(5_000, || async {
            node_c.state.chain.read().await.height() == 4
        })
        .await,
        "Node C failed to sync to height 4"
    );

    let tip_a = node_a.state.chain.read().await.tip_hash();
    assert_eq!(node_b.state.chain.read().await.tip_hash(), tip_a);
    assert_eq!(node_c.state.chain.read().await.tip_hash(), tip_a);

    // 3. Wallet A fetches public UTXOs from Node A RPC, signs strictly locally, broadcasts to Node A.
    let utxos_a: UtxosResponse = http_json_request(
        &rpc_a,
        Method::GET,
        &format!("/utxos/{}", wallet_a.address()),
        None::<&()>,
    )
    .await
    .unwrap();
    assert!(utxos_a.spendable_balance >= 50 * COIN);

    let avail: Vec<_> = utxos_a
        .utxos
        .into_iter()
        .map(|u| (u.outpoint, u.coin))
        .collect();
    let (signed_tx, fee) = wallet_a
        .build_and_sign_tx(
            &avail,
            &wallet_b.address().encode(),
            10 * COIN,
            2,
            0,
            utxos_a.next_height,
            utxos_a.coinbase_maturity,
        )
        .unwrap();
    let expected_txid = signed_tx.txid();

    let bcast: BroadcastTxResponse =
        http_json_request(&rpc_a, Method::POST, "/tx/broadcast", Some(&signed_tx))
            .await
            .unwrap();
    assert_eq!(bcast.txid, expected_txid);

    // 4. Verify transaction relayed via P2P to Node B and Node C mempools!
    assert!(
        wait_for(5_000, || async {
            node_b.state.mempool.read().await.contains(&expected_txid)
                && node_c.state.mempool.read().await.contains(&expected_txid)
        })
        .await,
        "Transaction was not relayed to Node B & Node C mempools"
    );

    // 5. Node B mines 1 block (including Wallet A's tx from mempool!) -> propagates to A and C!
    let mine_b: MineResponse = http_json_request(
        &rpc_b,
        Method::POST,
        "/mine",
        Some(&MineRequest {
            address: miner_b.address().encode(),
            blocks: 1,
            threads: 1,
        }),
    )
    .await
    .unwrap();
    assert_eq!(mine_b.mined[0].tx_count, 2);
    assert_eq!(mine_b.mined[0].fees, fee);

    assert!(
        wait_for(5_000, || async {
            node_a.state.chain.read().await.height() == 5
                && node_c.state.chain.read().await.height() == 5
        })
        .await,
        "Mined block did not propagate to Node A and Node C"
    );

    let tip_5 = node_b.state.chain.read().await.tip_hash();
    assert_eq!(node_a.state.chain.read().await.tip_hash(), tip_5);
    assert_eq!(node_c.state.chain.read().await.tip_hash(), tip_5);
    assert!(node_a.state.mempool.read().await.is_empty());
    assert!(node_c.state.mempool.read().await.is_empty());

    // 6. Verify Wallet B balance via Node C's HTTP RPC!
    let utxos_b_on_c: UtxosResponse = http_json_request(
        &rpc_c,
        Method::GET,
        &format!("/utxos/{}", wallet_b.address()),
        None::<&()>,
    )
    .await
    .unwrap();
    assert_eq!(utxos_b_on_c.spendable_balance, 10 * COIN);

    // Verify status endpoint on Node A.
    let status_a: StatusResponse = http_json_request(&rpc_a, Method::GET, "/status", None::<&()>)
        .await
        .unwrap();
    assert_eq!(status_a.height, 5);
    assert!(status_a.peer_count >= 1);

    // 7. Rogue Bitcoin-magic client rejected cleanly without affecting Node A.
    let mut rogue = TcpStream::connect(node_a.p2p_addr).await.unwrap();
    rogue
        .write_all(&[0xf9, 0xbe, 0xb4, 0xd9, 0, 0, 0, 0])
        .await
        .unwrap();
    drop(rogue);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(node_a.state.chain.read().await.height(), 5);

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ = fs::remove_dir_all(path_a);
    let _ = fs::remove_dir_all(path_b);
    let _ = fs::remove_dir_all(path_c);
}

#[tokio::test]
async fn p2p_fork_reorganization_to_heavier_chain() {
    let path_a = temp_data_path("reorg-a");
    let path_b = temp_data_path("reorg-b");

    let node_a = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        path_a.clone(),
        vec![],
    )
    .await
    .unwrap();
    let node_b = start_node(
        Network::Regtest,
        "127.0.0.1:0",
        "127.0.0.1:0",
        path_b.clone(),
        vec![],
    )
    .await
    .unwrap();

    let (miner_a, _) = Wallet::generate(Network::Regtest);
    let (miner_b, _) = Wallet::generate(Network::Regtest);

    // Disconnected nodes mine competing forks: Node A (height 2) vs Node B (height 4).
    node_a
        .state
        .mine_blocks(&miner_a.address().encode(), 2, 1)
        .await
        .unwrap();
    node_b
        .state
        .mine_blocks(&miner_b.address().encode(), 4, 1)
        .await
        .unwrap();
    assert_ne!(
        node_a.state.chain.read().await.tip_hash(),
        node_b.state.chain.read().await.tip_hash()
    );

    // Connect Node A -> Node B; Node A must reorganize onto Node B's heavier chain!
    connect_peer_once(&node_b.p2p_addr.to_string(), node_a.state.clone())
        .await
        .unwrap();

    let tip_b = node_b.state.chain.read().await.tip_hash();
    assert!(
        wait_for(5_000, || async {
            node_a.state.chain.read().await.tip_hash() == tip_b
                && node_a.state.chain.read().await.height() == 4
        })
        .await,
        "Node A did not reorganize onto heavier chain from Node B"
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ = fs::remove_dir_all(path_a);
    let _ = fs::remove_dir_all(path_b);
}
