use crate::node::{NodeState, PeerInfo};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use botcoin_core::{
    utxo_set_hash, Address, Block, Coin, Hash256, MempoolEntry, Network, OutPoint, Transaction,
};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};

/// Real-time node status response. Every field is derived directly from live chain,
/// database, mempool, peer, and runtime state (no simulated metrics).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StatusResponse {
    pub network: String,
    pub genesis_hash: Hash256,
    pub height: u64,
    pub headers_height: u64,
    pub best_block_hash: Hash256,
    /// Alias preserved for backward compatibility with v0.2 RPC callers.
    pub tip_hash: Hash256,
    pub chain_work: String,
    pub bits: String,
    pub difficulty: f64,
    pub network_hashrate_hps: f64,
    pub total_issued: u64,
    pub utxo_count: usize,
    /// Deterministic 256-bit cryptographic digest of the entire active UTXO set.
    #[serde(default)]
    pub utxo_set_hash: Hash256,
    pub db_size_bytes: u64,
    pub mempool_size: usize,
    pub mempool_bytes: usize,
    pub peer_count: usize,
    pub inbound_peers: usize,
    pub outbound_peers: usize,
    pub best_peer_height: u64,
    pub sync_status: String,
    pub uptime_secs: u64,
    pub known_blocks: usize,
    pub orphan_blocks: usize,
    pub p2p_security_mode: String,
    pub pq_peer_id: Hash256,
    pub pq_active: bool,
    pub legacy_output_sunset: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UtxosResponse {
    pub network: Network,
    pub address: String,
    pub next_height: u64,
    pub coinbase_maturity: u64,
    pub spendable_balance: u64,
    pub immature_balance: u64,
    pub utxos: Vec<UtxoItem>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UtxoItem {
    pub outpoint: OutPoint,
    pub coin: Coin,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BroadcastTxResponse {
    pub txid: Hash256,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MineRequest {
    pub address: String,
    #[serde(default = "default_one_block")]
    pub blocks: u32,
    #[serde(default = "default_one_thread")]
    pub threads: usize,
}

fn default_one_block() -> u32 {
    1
}
fn default_one_thread() -> usize {
    1
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MinedBlockSummary {
    pub height: u64,
    pub hash: Hash256,
    pub tx_count: usize,
    pub subsidy: u64,
    pub fees: u64,
    pub hashes_tried: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MineResponse {
    pub mined: Vec<MinedBlockSummary>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ErrorBody>) {
    (status, Json(ErrorBody { error: msg.into() }))
}

/// Validate that RPC binds strictly to loopback (`127.0.0.1` / `::1`) unless
/// `allow_unsafe_public_rpc` is explicitly enabled.
pub fn validate_rpc_bind_addr(
    bind_addr: &str,
    allow_unsafe_public_rpc: bool,
) -> std::io::Result<SocketAddr> {
    let addr: SocketAddr = bind_addr.parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid RPC bind address '{bind_addr}': {e}"),
        )
    })?;
    if !addr.ip().is_loopback() && !allow_unsafe_public_rpc {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing to bind unauthenticated RPC to non-loopback address {addr}; bind to 127.0.0.1 or pass --allow-unsafe-public-rpc"
            ),
        ));
    }
    Ok(addr)
}

async fn rpc_status(State(state): State<NodeState>) -> Json<StatusResponse> {
    let chain = state.chain.read().await;
    let mp = state.mempool.read().await;
    let peers = state.peers.read().await;
    let tip = chain.tip_entry();

    let inbound_peers = peers.values().filter(|p| !p.outbound).count();
    let outbound_peers = peers.values().filter(|p| p.outbound).count();
    let peer_count = peers.len();
    let best_peer_height = peers.values().map(|p| p.best_height).max().unwrap_or(0);
    let headers_height = chain.headers_height();

    let sync_status = if peer_count == 0 {
        "standalone".to_string()
    } else if tip.height < best_peer_height || tip.height < headers_height {
        "syncing".to_string()
    } else {
        "synced".to_string()
    };

    Json(StatusResponse {
        network: chain.network().network_id().to_string(),
        genesis_hash: chain.genesis_hash(),
        height: tip.height,
        headers_height,
        best_block_hash: tip.hash,
        tip_hash: tip.hash,
        chain_work: tip.chain_work.to_hex(),
        bits: format!("0x{:08x}", tip.header.bits),
        difficulty: chain.current_difficulty(),
        network_hashrate_hps: chain.network_hashrate_hps(120),
        total_issued: chain.total_issued(),
        utxo_count: chain.utxos().len(),
        utxo_set_hash: utxo_set_hash(chain.utxos()),
        db_size_bytes: chain.db_size_bytes(),
        mempool_size: mp.len(),
        mempool_bytes: mp.total_bytes(),
        peer_count,
        inbound_peers,
        outbound_peers,
        best_peer_height,
        sync_status,
        uptime_secs: state.uptime_secs(),
        known_blocks: chain.known_block_count(),
        orphan_blocks: chain.orphan_count(),
        p2p_security_mode: match state.p2p_security {
            crate::tls::P2pSecurityMode::PqStrict => "pq-tls13-x25519mlkem768-mldsa65".into(),
            crate::tls::P2pSecurityMode::InsecurePlaintextTestOnly => {
                "insecure-plaintext-test-only".into()
            }
        },
        pq_peer_id: state.pq_tls.pq_peer_id,
        pq_active: chain.params().is_pq_active(tip.height + 1),
        legacy_output_sunset: chain.params().is_legacy_output_sunset(tip.height + 1),
    })
}

async fn rpc_chain(State(state): State<NodeState>) -> Json<Vec<Block>> {
    let chain = state.chain.read().await;
    Json(chain.active_blocks().into_iter().cloned().collect())
}

async fn rpc_block(
    State(state): State<NodeState>,
    Path(id): Path<String>,
) -> Result<Json<Block>, (StatusCode, Json<ErrorBody>)> {
    let chain = state.chain.read().await;
    if let Ok(height) = id.parse::<u64>() {
        return chain
            .get_block_at_height(height)
            .cloned()
            .map(Json)
            .ok_or_else(|| {
                json_err(
                    StatusCode::NOT_FOUND,
                    format!("block height {height} not found"),
                )
            });
    }
    let hash = Hash256::from_hex(&id)
        .map_err(|_| json_err(StatusCode::BAD_REQUEST, "invalid block height or hash"))?;
    chain
        .get_block(&hash)
        .cloned()
        .map(Json)
        .ok_or_else(|| json_err(StatusCode::NOT_FOUND, format!("block {hash} not found")))
}

async fn rpc_tx(
    State(state): State<NodeState>,
    Path(txid_str): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorBody>)> {
    let txid = Hash256::from_hex(&txid_str)
        .map_err(|_| json_err(StatusCode::BAD_REQUEST, "invalid txid hex"))?;
    if let Some(entry) = state.mempool.read().await.get(&txid).cloned() {
        return Ok(Json(serde_json::json!({
            "confirmed": false,
            "fee": entry.fee,
            "size": entry.size,
            "tx": entry.tx,
        })));
    }
    let chain = state.chain.read().await;
    if let Some((block_hash, height, tx)) = chain.find_transaction(&txid) {
        return Ok(Json(serde_json::json!({
            "confirmed": true,
            "block_hash": block_hash,
            "height": height,
            "confirmations": chain.height().saturating_sub(height) + 1,
            "tx": tx,
        })));
    }
    Err(json_err(
        StatusCode::NOT_FOUND,
        format!("tx {txid} not found"),
    ))
}

async fn rpc_utxos(
    State(state): State<NodeState>,
    Path(address): Path<String>,
) -> Result<Json<UtxosResponse>, (StatusCode, Json<ErrorBody>)> {
    Address::decode_for_network(&address, state.network)
        .map_err(|e| json_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let chain = state.chain.read().await;
    let (spendable, immature, list) = chain.address_utxos(&address);
    Ok(Json(UtxosResponse {
        network: chain.network(),
        address,
        next_height: chain.height() + 1,
        coinbase_maturity: chain.params().coinbase_maturity,
        spendable_balance: spendable,
        immature_balance: immature,
        utxos: list
            .into_iter()
            .map(|(outpoint, coin)| UtxoItem { outpoint, coin })
            .collect(),
    }))
}

async fn rpc_mempool(State(state): State<NodeState>) -> Json<Vec<MempoolEntry>> {
    let mp = state.mempool.read().await;
    Json(mp.entries().into_iter().cloned().collect())
}

async fn rpc_peers(State(state): State<NodeState>) -> Json<Vec<PeerInfo>> {
    Json(state.peer_infos().await)
}

async fn rpc_broadcast_tx(
    State(state): State<NodeState>,
    Json(tx): Json<Transaction>,
) -> Result<Json<BroadcastTxResponse>, (StatusCode, Json<ErrorBody>)> {
    let txid = state
        .submit_transaction(tx, None)
        .await
        .map_err(|e| json_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(BroadcastTxResponse {
        txid,
        status: "accepted".into(),
    }))
}

async fn rpc_mine(
    State(state): State<NodeState>,
    Json(req): Json<MineRequest>,
) -> Result<Json<MineResponse>, (StatusCode, Json<ErrorBody>)> {
    if req.blocks == 0 || req.blocks > 200 {
        return Err(json_err(
            StatusCode::BAD_REQUEST,
            "blocks must be between 1 and 200",
        ));
    }
    let mined = state
        .mine_blocks(&req.address, req.blocks, req.threads.max(1))
        .await
        .map_err(|e| json_err(StatusCode::BAD_REQUEST, e.to_string()))?;

    let chain = state.chain.read().await;
    let summaries = mined
        .into_iter()
        .map(|mb| {
            let height = chain
                .get_entry(&mb.hash)
                .map(|e| e.height)
                .unwrap_or_else(|| chain.height());
            MinedBlockSummary {
                height,
                hash: mb.hash,
                tx_count: mb.block.transactions.len(),
                subsidy: mb.subsidy,
                fees: mb.total_fees,
                hashes_tried: mb.hashes_tried,
            }
        })
        .collect();
    Ok(Json(MineResponse { mined: summaries }))
}

pub fn build_router(state: NodeState) -> Router {
    Router::new()
        .route("/status", get(rpc_status))
        .route("/chain", get(rpc_chain))
        .route("/block/{id}", get(rpc_block))
        .route("/tx/{txid}", get(rpc_tx))
        .route("/utxos/{address}", get(rpc_utxos))
        .route("/mempool", get(rpc_mempool))
        .route("/peers", get(rpc_peers))
        .route("/tx/broadcast", post(rpc_broadcast_tx))
        .route("/mine", post(rpc_mine))
        .with_state(state)
}

/// Bind and spawn the local HTTP RPC server with instant graceful shutdown support.
pub async fn start_rpc_server(
    bind_addr: &str,
    allow_unsafe_public_rpc: bool,
    state: NodeState,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let validated = validate_rpc_bind_addr(bind_addr, allow_unsafe_public_rpc)?;
    let listener = TcpListener::bind(validated).await?;
    let local_addr = listener.local_addr()?;
    let shutdown_state = state.clone();
    let app = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                if !shutdown_state.is_shutting_down() {
                    shutdown_state.shutdown_notify.notified().await;
                }
            })
            .await;
    });
    Ok((local_addr, handle))
}

/// Lightweight local HTTP/1.1 JSON client used by CLI commands (never sends private keys).
pub async fn http_json_request<T: for<'de> Deserialize<'de>>(
    base_url: &str,
    method: Method,
    path: &str,
    body: Option<&impl Serialize>,
) -> std::result::Result<T, String> {
    let authority = base_url.trim_start_matches("http://").trim_end_matches('/');
    let stream = TcpStream::connect(authority)
        .await
        .map_err(|e| format!("failed to connect to RPC {authority}: {e}"))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| format!("HTTP handshake failed: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let payload = match body {
        Some(b) => serde_json::to_vec(b).map_err(|e| e.to_string())?,
        None => Vec::new(),
    };
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", authority)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(payload)))
        .map_err(|e| e.to_string())?;

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("RPC request failed: {e}"))?;
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("failed reading RPC response: {e}"))?
        .to_bytes();

    if !status.is_success() {
        let msg = serde_json::from_slice::<ErrorBody>(&bytes)
            .map(|e| e.error)
            .unwrap_or_else(|_| String::from_utf8_lossy(&bytes).to_string());
        return Err(format!("RPC HTTP {}: {}", status.as_u16(), msg));
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON from RPC: {e}"))
}
