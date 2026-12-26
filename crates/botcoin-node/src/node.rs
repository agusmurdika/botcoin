use crate::protocol::{InvItem, InvType, NetMessage};
use crate::tls::{P2pSecurityMode, PqTlsContext};
use botcoin_core::{
    mine_block_template, AddBlockOutcome, Address, Block, Blockchain, Error, Hash256, Mempool,
    MinedBlock, Network, Result, Transaction,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Notify, RwLock};

/// Global & per-IP peer connection caps (anti-Sybil / anti-resource-exhaustion).
pub const MAX_PEERS: usize = 64;
pub const MAX_INBOUND_PEERS: usize = 48;
pub const MAX_OUTBOUND_PEERS: usize = 16;
pub const MAX_PEERS_PER_PUBLIC_IP: usize = 3;
pub const MAX_PEERS_PER_LOOPBACK_IP: usize = 16;
pub const MAX_KNOWN_ADDRS: usize = 512;

/// Bounded per-peer inventory memory limit so a malicious peer cannot grow RAM unboundedly.
pub const MAX_PEER_KNOWN_INV: usize = 10_000;

/// Misbehavior score threshold that triggers disconnect and temporary IP ban.
pub const BAN_THRESHOLD: u32 = 100;
pub const BAN_DURATION: Duration = Duration::from_secs(15 * 60);
/// Bounded cache of recently verified PQ PeerAuth transcript hashes (application-layer replay guard).
pub const MAX_SEEN_AUTH_TRANSCRIPTS: usize = 10_000;
/// Maximum consecutive failed TLS/PeerAuth attempts from a non-loopback IP before temporary ban.
pub const MAX_HANDSHAKE_FAILURES_BEFORE_BAN: u32 = 5;

/// Current Unix timestamp in seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Fixed-capacity FIFO-evicting hash set for bounded per-peer memory accounting.
#[derive(Clone, Debug)]
pub struct BoundedHashSet<T: Eq + Hash + Clone> {
    cap: usize,
    set: HashSet<T>,
    order: VecDeque<T>,
}

impl<T: Eq + Hash + Clone> BoundedHashSet<T> {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Insert `item`, returning `true` if it was newly inserted. Evicts oldest if at capacity.
    pub fn insert(&mut self, item: T) -> bool {
        if self.set.contains(&item) {
            return false;
        }
        while self.order.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        self.order.push_back(item.clone());
        self.set.insert(item);
        true
    }

    pub fn contains(&self, item: &T) -> bool {
        self.set.contains(item)
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

/// Runtime metadata and outbound channel for one connected peer.
#[derive(Clone, Debug)]
pub struct PeerHandle {
    pub id: u64,
    pub remote_addr: SocketAddr,
    pub dialed_target: Option<String>,
    pub listen_addr: Option<String>,
    pub outbound: bool,
    pub user_agent: String,
    pub peer_nonce: u64,
    pub pq_peer_id: Hash256,
    pub tls_kx_group: String,
    pub best_height: u64,
    pub tip_hash: Hash256,
    pub tx: mpsc::Sender<NetMessage>,
    pub known_inv: BoundedHashSet<Hash256>,
    pub misbehavior_score: u32,
    pub bytes_received: u64,
    pub messages_received: u64,
    pub connected_at: Instant,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: u64,
    pub remote_addr: String,
    pub listen_addr: Option<String>,
    pub outbound: bool,
    pub user_agent: String,
    pub pq_peer_id: Hash256,
    pub tls_kx_group: String,
    pub best_height: u64,
    pub tip_hash: Hash256,
    pub misbehavior_score: u32,
    pub bytes_received: u64,
    pub messages_received: u64,
    pub connected_secs: u64,
}

/// Shared state of a running BotCoin full node.
#[derive(Clone)]
pub struct NodeState {
    pub network: Network,
    pub chain: Arc<RwLock<Blockchain>>,
    pub mempool: Arc<RwLock<Mempool>>,
    pub data_path: PathBuf,
    pub p2p_listen_port: Arc<AtomicU64>,
    pub local_p2p_addr: Arc<RwLock<Option<SocketAddr>>>,
    pub external_addr: Arc<RwLock<Option<String>>>,
    pub self_addrs: Arc<RwLock<HashSet<String>>>,
    pub node_nonce: u64,
    pub p2p_security: P2pSecurityMode,
    pub pq_tls: Arc<PqTlsContext>,
    pub started_at: Instant,
    pub shutdown: Arc<AtomicBool>,
    pub shutdown_notify: Arc<Notify>,
    pub peers: Arc<RwLock<HashMap<u64, PeerHandle>>>,
    pub seed_peers: Arc<RwLock<Vec<String>>>,
    pub known_addrs: Arc<RwLock<HashSet<String>>>,
    pub banned_ips: Arc<RwLock<HashMap<IpAddr, Instant>>>,
    pub seen_auth_transcripts: Arc<RwLock<BoundedHashSet<[u8; 32]>>>,
    pub auth_failures: Arc<AtomicU64>,
    pub handshake_failures_by_ip: Arc<RwLock<HashMap<IpAddr, u32>>>,
    pub next_peer_id: Arc<AtomicU64>,
    pub miner_cancel: Arc<RwLock<Arc<AtomicBool>>>,
}

impl NodeState {
    pub fn new(
        chain: Blockchain,
        data_path: PathBuf,
        listen_port: u16,
        p2p_security: P2pSecurityMode,
        pq_tls: Arc<PqTlsContext>,
    ) -> Self {
        let network = chain.network();
        let mempool = Mempool::new(chain.params().clone());
        let node_nonce = rand::rngs::OsRng.next_u64();
        Self {
            network,
            chain: Arc::new(RwLock::new(chain)),
            mempool: Arc::new(RwLock::new(mempool)),
            data_path,
            p2p_listen_port: Arc::new(AtomicU64::new(listen_port as u64)),
            local_p2p_addr: Arc::new(RwLock::new(None)),
            external_addr: Arc::new(RwLock::new(None)),
            self_addrs: Arc::new(RwLock::new(HashSet::new())),
            node_nonce,
            p2p_security,
            pq_tls,
            started_at: Instant::now(),
            shutdown: Arc::new(AtomicBool::new(false)),
            shutdown_notify: Arc::new(Notify::new()),
            peers: Arc::new(RwLock::new(HashMap::new())),
            seed_peers: Arc::new(RwLock::new(Vec::new())),
            known_addrs: Arc::new(RwLock::new(HashSet::new())),
            banned_ips: Arc::new(RwLock::new(HashMap::new())),
            seen_auth_transcripts: Arc::new(RwLock::new(BoundedHashSet::new(
                MAX_SEEN_AUTH_TRANSCRIPTS,
            ))),
            auth_failures: Arc::new(AtomicU64::new(0)),
            handshake_failures_by_ip: Arc::new(RwLock::new(HashMap::new())),
            next_peer_id: Arc::new(AtomicU64::new(1)),
            miner_cancel: Arc::new(RwLock::new(Arc::new(AtomicBool::new(false)))),
        }
    }

    pub fn listen_port(&self) -> u16 {
        self.p2p_listen_port.load(Ordering::Relaxed) as u16
    }

    pub fn set_listen_port(&self, port: u16) {
        self.p2p_listen_port.store(port as u64, Ordering::Relaxed);
    }

    pub async fn set_local_p2p_addr(&self, addr: SocketAddr) {
        self.set_listen_port(addr.port());
        *self.local_p2p_addr.write().await = Some(addr);
        if !addr.ip().is_unspecified() {
            self.self_addrs.write().await.insert(addr.to_string());
        }
    }

    pub async fn set_external_addr(&self, addr: Option<String>) {
        if let Some(ref a) = addr {
            self.self_addrs.write().await.insert(a.clone());
        }
        *self.external_addr.write().await = addr;
    }

    pub async fn record_self_addr(&self, addr: String) {
        let mut s = self.self_addrs.write().await;
        if s.len() < 64 {
            s.insert(addr);
        }
    }

    /// Check whether `candidate` resolves/matches this node's own listening or external endpoint
    /// (preventing wasted self-dials on LAN/WAN hosts).
    pub async fn is_self_addr(&self, candidate: &str) -> bool {
        if self.self_addrs.read().await.contains(candidate) {
            return true;
        }
        if let Some(ext) = self.external_addr.read().await.as_deref() {
            if ext == candidate {
                return true;
            }
        }
        let port = self.listen_port();
        if port == 0 {
            return false;
        }
        if let Ok(sa) = candidate.parse::<SocketAddr>() {
            if sa.port() != port {
                return false;
            }
            if let Some(bound) = *self.local_p2p_addr.read().await {
                if bound == sa {
                    return true;
                }
                if bound.ip().is_unspecified() && sa.ip().is_loopback() {
                    return true;
                }
            }
            if sa.ip().is_loopback() {
                // Only treat loopback as self if we're bound to loopback or wildcard (0.0.0.0 / ::)
                return match *self.local_p2p_addr.read().await {
                    Some(b) => b.ip().is_loopback() || b.ip().is_unspecified(),
                    None => true,
                };
            }
        }
        false
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed)
    }

    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub async fn is_banned(&self, ip: IpAddr) -> bool {
        let mut bans = self.banned_ips.write().await;
        if let Some(&until) = bans.get(&ip) {
            if Instant::now() < until {
                return true;
            }
            bans.remove(&ip);
        }
        false
    }

    pub async fn ban_ip(&self, ip: IpAddr) {
        let mut bans = self.banned_ips.write().await;
        bans.insert(ip, Instant::now() + BAN_DURATION);
    }

    /// Record a failed TLS or ML-DSA-65 `PeerAuth` handshake attempt.
    /// Temporarily bans non-loopback IPs after `MAX_HANDSHAKE_FAILURES_BEFORE_BAN` failures.
    pub async fn record_handshake_failure(&self, ip: IpAddr) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
        if ip.is_loopback() {
            return;
        }
        let should_ban = {
            let mut map = self.handshake_failures_by_ip.write().await;
            if map.len() >= 4_096 {
                map.clear();
            }
            let count = map.entry(ip).or_insert(0);
            *count = count.saturating_add(1);
            *count >= MAX_HANDSHAKE_FAILURES_BEFORE_BAN
        };
        if should_ban {
            self.ban_ip(ip).await;
        }
    }

    /// Check whether a new connection from `ip` (`is_outbound`) fits within global,
    /// directional (inbound/outbound), and per-IP connection limits.
    pub async fn can_accept_peer(&self, ip: IpAddr, is_outbound: bool) -> bool {
        let peers = self.peers.read().await;
        if peers.len() >= MAX_PEERS {
            return false;
        }
        let dir_count = peers.values().filter(|p| p.outbound == is_outbound).count();
        let dir_cap = if is_outbound {
            MAX_OUTBOUND_PEERS
        } else {
            MAX_INBOUND_PEERS
        };
        if dir_count >= dir_cap {
            return false;
        }
        let per_ip_limit = if ip.is_loopback() {
            MAX_PEERS_PER_LOOPBACK_IP
        } else {
            MAX_PEERS_PER_PUBLIC_IP
        };
        let ip_count = peers.values().filter(|p| p.remote_addr.ip() == ip).count();
        ip_count < per_ip_limit
    }

    /// Increment misbehavior score for `peer_id`; returns `true` if peer exceeded `BAN_THRESHOLD`.
    pub async fn record_misbehavior(&self, peer_id: u64, points: u32) -> bool {
        let mut ban_target = None;
        {
            let mut peers = self.peers.write().await;
            if let Some(p) = peers.get_mut(&peer_id) {
                p.misbehavior_score = p.misbehavior_score.saturating_add(points);
                if p.misbehavior_score >= BAN_THRESHOLD {
                    ban_target = Some(p.remote_addr.ip());
                }
            }
        }
        if let Some(ip) = ban_target {
            self.ban_ip(ip).await;
            return true;
        }
        false
    }

    pub async fn peer_infos(&self) -> Vec<PeerInfo> {
        let peers = self.peers.read().await;
        peers
            .values()
            .map(|p| PeerInfo {
                id: p.id,
                remote_addr: p.remote_addr.to_string(),
                listen_addr: p.listen_addr.clone(),
                outbound: p.outbound,
                user_agent: p.user_agent.clone(),
                pq_peer_id: p.pq_peer_id,
                tls_kx_group: p.tls_kx_group.clone(),
                best_height: p.best_height,
                tip_hash: p.tip_hash,
                misbehavior_score: p.misbehavior_score,
                bytes_received: p.bytes_received,
                messages_received: p.messages_received,
                connected_secs: p.connected_at.elapsed().as_secs(),
            })
            .collect()
    }

    /// Persist chain if not already backed by ACID `redb` storage.
    pub async fn persist_chain(&self) -> Result<()> {
        let chain = self.chain.read().await;
        chain.save(&self.data_path)
    }

    /// Signal any active background CPU miner to restart on the new tip.
    pub async fn cancel_current_mining(&self) {
        let cancel = self.miner_cancel.read().await.clone();
        cancel.store(true, Ordering::Release);
    }

    /// Validate a transaction against the active UTXO set, add to mempool, and gossip `Inv(Tx)`
    /// to peers that have not yet seen it (`exclude_peer` avoids echoing back to sender).
    pub async fn submit_transaction(
        &self,
        tx: Transaction,
        exclude_peer: Option<u64>,
    ) -> Result<Hash256> {
        let (utxos, next_height, mtp) = {
            let chain = self.chain.read().await;
            (
                chain.utxos().clone(),
                chain.height() + 1,
                chain.median_time_past(chain.tip_hash()),
            )
        };
        let entry = {
            let mut mp = self.mempool.write().await;
            mp.add_transaction(tx, &utxos, next_height, mtp, unix_now())?
        };
        self.broadcast_inv(
            vec![InvItem {
                kind: InvType::Tx,
                hash: entry.txid,
            }],
            exclude_peer,
        )
        .await;
        Ok(entry.txid)
    }

    /// Validate and connect a block to the blockchain (committing atomically in `redb`),
    /// reconcile mempool, cancel stale mining work, and announce `Inv(Block)` to peers.
    pub async fn submit_block(
        &self,
        block: Block,
        exclude_peer: Option<u64>,
    ) -> Result<AddBlockOutcome> {
        let block_hash = block.hash();
        let block_txs = block.transactions.clone();

        let (outcome, utxos_after, next_height, mtp_after) = {
            let mut chain = self.chain.write().await;
            let outcome = chain.add_block(block, unix_now())?;
            let utxos = chain.utxos().clone();
            let nh = chain.height() + 1;
            let mtp = chain.median_time_past(chain.tip_hash());
            (outcome, utxos, nh, mtp)
        };

        match &outcome {
            AddBlockOutcome::Extended { .. } => {
                {
                    let mut mp = self.mempool.write().await;
                    mp.remove_for_block(&block_txs);
                }
                self.cancel_current_mining().await;
                let _ = self.persist_chain().await;
                self.broadcast_inv(
                    vec![InvItem {
                        kind: InvType::Block,
                        hash: block_hash,
                    }],
                    exclude_peer,
                )
                .await;
            }
            AddBlockOutcome::Reorganized {
                disconnected_txs, ..
            } => {
                {
                    let mut mp = self.mempool.write().await;
                    mp.remove_for_block(&block_txs);
                    mp.revalidate_with_reorg(
                        disconnected_txs.clone(),
                        &utxos_after,
                        next_height,
                        mtp_after,
                        unix_now(),
                    );
                }
                self.cancel_current_mining().await;
                let _ = self.persist_chain().await;
                self.broadcast_inv(
                    vec![InvItem {
                        kind: InvType::Block,
                        hash: block_hash,
                    }],
                    exclude_peer,
                )
                .await;
            }
            AddBlockOutcome::SideBranch { .. } => {
                let _ = self.persist_chain().await;
            }
            AddBlockOutcome::Duplicate | AddBlockOutcome::Orphan { .. } => {}
        }

        Ok(outcome)
    }

    /// Broadcast an inventory announcement to every connected peer that doesn't already know it.
    pub async fn broadcast_inv(&self, items: Vec<InvItem>, exclude_peer: Option<u64>) {
        if items.is_empty() {
            return;
        }
        let mut targets: Vec<(mpsc::Sender<NetMessage>, Vec<InvItem>)> = Vec::new();
        {
            let mut peers = self.peers.write().await;
            for peer in peers.values_mut() {
                if Some(peer.id) == exclude_peer {
                    continue;
                }
                let unseen: Vec<InvItem> = items
                    .iter()
                    .filter(|item| peer.known_inv.insert(item.hash))
                    .cloned()
                    .collect();
                if !unseen.is_empty() {
                    targets.push((peer.tx.clone(), unseen));
                }
            }
        }
        for (tx, unseen) in targets {
            let _ = tx.try_send(NetMessage::Inv(unseen));
        }
    }

    /// Mine `count` real SHA-256d blocks on CPU (including valid mempool transactions & fees),
    /// connect each mined block to the node's chain, commit atomically, and broadcast via P2P.
    pub async fn mine_blocks(
        &self,
        miner_address_str: &str,
        count: u32,
        threads: usize,
    ) -> Result<Vec<MinedBlock>> {
        let miner_addr = Address::decode_for_network(miner_address_str, self.network)?;
        let mut mined = Vec::with_capacity(count as usize);

        for _ in 0..count {
            let (chain_snap, mp_snap) = {
                let c = self.chain.read().await.snapshot_in_memory();
                let m = self.mempool.read().await.clone();
                (c, m)
            };
            let cancel = Arc::new(AtomicBool::new(false));
            {
                let mut guard = self.miner_cancel.write().await;
                *guard = Arc::clone(&cancel);
            }
            let addr_clone = miner_addr.clone();
            let now = unix_now();
            let res = tokio::task::spawn_blocking(move || {
                mine_block_template(
                    &chain_snap,
                    Some(&mp_snap),
                    &addr_clone,
                    now,
                    threads.max(1),
                    b"BotCoin-CPU-Miner",
                    Some(cancel),
                )
            })
            .await
            .map_err(|e| Error::InvalidBlock(format!("miner task join error: {e}")))??;

            if let Some(mb) = res {
                self.submit_block(mb.block.clone(), None).await?;
                mined.push(mb);
            }
        }
        Ok(mined)
    }
}
