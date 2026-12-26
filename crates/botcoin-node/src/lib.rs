pub mod node;
pub mod p2p;
pub mod protocol;
pub mod rpc;
pub mod tls;

use botcoin_core::{Blockchain, Network};
use node::NodeState;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tls::{load_or_create_node_identity, P2pSecurityMode, PqTlsContext};
use tokio::task::JoinHandle;

/// Handle to a running in-process BotCoin full node (used by CLI and integration tests).
pub struct RunningNode {
    pub state: NodeState,
    pub p2p_addr: SocketAddr,
    pub rpc_addr: SocketAddr,
    accept_handle: Option<JoinHandle<()>>,
    maint_handle: Option<JoinHandle<()>>,
    rpc_handle: Option<JoinHandle<()>>,
}

impl RunningNode {
    /// Gracefully stop all background P2P, maintenance, mining, and HTTP RPC tasks and
    /// wait until all database handles are cleanly released.
    pub async fn shutdown(mut self) {
        self.state.request_shutdown();
        self.state.cancel_current_mining().await;
        let _ = self.state.persist_chain().await;
        if let Some(h) = self.accept_handle.take() {
            let _ = h.await;
        }
        if let Some(h) = self.maint_handle.take() {
            let _ = h.await;
        }
        if let Some(h) = self.rpc_handle.take() {
            let _ = h.await;
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while (!self.state.peers.read().await.is_empty()
            || Arc::strong_count(&self.state.chain) > 1)
            && tokio::time::Instant::now() < deadline
        {
            self.state.shutdown_notify.notify_waiters();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        drop(self.state);
        tokio::task::yield_now().await;
    }
}

/// Start a full BotCoin node with ACID `redb` storage, **strict PQ TLS 1.3 `X25519MLKEM768` +
/// ML-DSA-65 mutual peer authentication**, automatic seed reconnection, and loopback-protected HTTP RPC.
pub async fn start_node(
    network: Network,
    p2p_bind: &str,
    rpc_bind: &str,
    data_path: PathBuf,
    connect_peers: Vec<String>,
) -> std::result::Result<RunningNode, Box<dyn std::error::Error + Send + Sync>> {
    start_node_with_options(
        network,
        p2p_bind,
        rpc_bind,
        data_path,
        connect_peers,
        false,
        P2pSecurityMode::PqStrict,
    )
    .await
}

/// Start a full BotCoin node with explicit RPC bind and P2P security options.
pub async fn start_node_with_options(
    network: Network,
    p2p_bind: &str,
    rpc_bind: &str,
    data_path: PathBuf,
    connect_peers: Vec<String>,
    allow_unsafe_public_rpc: bool,
    p2p_security: P2pSecurityMode,
) -> std::result::Result<RunningNode, Box<dyn std::error::Error + Send + Sync>> {
    start_node_full(
        network,
        p2p_bind,
        rpc_bind,
        data_path,
        connect_peers,
        None,
        allow_unsafe_public_rpc,
        p2p_security,
    )
    .await
}

/// Start a full BotCoin node with full LAN/WAN configuration including optional `--external-addr`.
#[allow(clippy::too_many_arguments)]
pub async fn start_node_full(
    network: Network,
    p2p_bind: &str,
    rpc_bind: &str,
    data_path: PathBuf,
    connect_peers: Vec<String>,
    external_addr: Option<String>,
    allow_unsafe_public_rpc: bool,
    p2p_security: P2pSecurityMode,
) -> std::result::Result<RunningNode, Box<dyn std::error::Error + Send + Sync>> {
    if network == Network::Mainnet && p2p_security != P2pSecurityMode::PqStrict {
        return Err(
            "insecure plaintext P2P fallback is strictly forbidden on BotCoin Mainnet".into(),
        );
    }
    rpc::validate_rpc_bind_addr(rpc_bind, allow_unsafe_public_rpc)?;

    let pq_identity = load_or_create_node_identity(&data_path)?;
    let pq_tls = Arc::new(PqTlsContext::new(pq_identity)?);

    let chain = Blockchain::open_or_create(&data_path, network)?;
    let state = NodeState::new(chain, data_path, 0, p2p_security, pq_tls);
    state.set_external_addr(external_addr).await;
    {
        let mut seeds = state.seed_peers.write().await;
        *seeds = connect_peers.clone();
    }

    let (p2p_addr, accept_handle, maint_handle) =
        p2p::start_p2p_listener(p2p_bind, state.clone()).await?;
    let (rpc_addr, rpc_handle) =
        rpc::start_rpc_server(rpc_bind, allow_unsafe_public_rpc, state.clone()).await?;

    for peer in connect_peers {
        p2p::spawn_connect_peer(peer, state.clone());
    }

    Ok(RunningNode {
        state,
        p2p_addr,
        rpc_addr,
        accept_handle: Some(accept_handle),
        maint_handle: Some(maint_handle),
        rpc_handle: Some(rpc_handle),
    })
}
