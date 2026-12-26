use crate::node::{
    BoundedHashSet, NodeState, PeerHandle, MAX_KNOWN_ADDRS, MAX_OUTBOUND_PEERS, MAX_PEER_KNOWN_INV,
};
use crate::protocol::{
    read_frame, read_frame_with_size, write_frame, InvItem, InvType, NetMessage, MAX_ADDR_PER_MSG,
    MAX_HEADERS_PER_MSG, PROTOCOL_VERSION, USER_AGENT,
};
use crate::tls::{
    compute_pq_handshake_transcript, compute_pq_peer_id, pq_auth_context, P2pSecurityMode,
    TlsChannelBinding,
};
use botcoin_core::{
    ml_dsa_65_verify, AddBlockOutcome, Hash256, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(120);
const PING_INTERVAL: Duration = Duration::from_secs(45);
const PEER_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(2);
const PEER_CHANNEL_CAPACITY: usize = 256;

/// Per-peer sliding window rate limits (frames and bytes per 10 seconds).
const MAX_FRAMES_PER_WINDOW: u32 = 400;
const MAX_BYTES_PER_WINDOW: usize = 32 * 1024 * 1024; // 32 MiB / 10s (accommodates PQ block bursts)
const RATE_WINDOW: Duration = Duration::from_secs(10);

struct RateLimiter {
    window_start: Instant,
    frames: u32,
    bytes: usize,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            frames: 0,
            bytes: 0,
        }
    }

    fn check(&mut self, frame_bytes: usize) -> bool {
        if self.window_start.elapsed() >= RATE_WINDOW {
            self.window_start = Instant::now();
            self.frames = 0;
            self.bytes = 0;
        }
        self.frames = self.frames.saturating_add(1);
        self.bytes = self.bytes.saturating_add(frame_bytes);
        self.frames <= MAX_FRAMES_PER_WINDOW && self.bytes <= MAX_BYTES_PER_WINDOW
    }
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Bind P2P listener and spawn background accept + peer maintenance loops.
/// Returns `(local_addr, accept_handle, maintenance_handle)`.
pub async fn start_p2p_listener(
    bind_addr: &str,
    state: NodeState,
) -> std::io::Result<(
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    state.set_local_p2p_addr(local_addr).await;

    let accept_state = state.clone();
    let accept_handle = tokio::spawn(async move {
        loop {
            if accept_state.is_shutting_down() {
                break;
            }
            tokio::select! {
                _ = accept_state.shutdown_notify.notified() => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, remote_addr)) => {
                            let st = accept_state.clone();
                            tokio::spawn(async move {
                                handle_connection(stream, remote_addr, None, false, st).await;
                            });
                        }
                        Err(_) => {
                            time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
    });

    let maint_handle = start_peer_maintenance(state);
    Ok((local_addr, accept_handle, maint_handle))
}

/// Background peer maintenance loop:
/// - Automatically reconnects disconnected seed peers (disconnection recovery).
/// - Dials discovered peers from `known_addrs` up to `MAX_OUTBOUND_PEERS`.
/// - Periodically triggers `GetHeaders` when any peer advertises a higher height.
fn start_peer_maintenance(state: NodeState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = time::interval(PEER_MAINTENANCE_INTERVAL);
        ticker.tick().await;
        while !state.is_shutting_down() {
            tokio::select! {
                _ = state.shutdown_notify.notified() => break,
                _ = ticker.tick() => {}
            }
            if state.is_shutting_down() {
                break;
            }

            // 1. Reconnect dropped seed peers.
            let seeds = state.seed_peers.read().await.clone();
            for seed in seeds {
                if !is_connected_to_addr(&state, &seed).await {
                    spawn_connect_peer(seed, state.clone());
                }
            }

            // 2. Dial discovered addresses if below outbound target.
            let outbound_count = state
                .peers
                .read()
                .await
                .values()
                .filter(|p| p.outbound)
                .count();
            if outbound_count < MAX_OUTBOUND_PEERS {
                let candidates: Vec<String> =
                    state.known_addrs.read().await.iter().cloned().collect();
                let mut dialed = 0usize;
                let budget = MAX_OUTBOUND_PEERS - outbound_count;
                for cand in candidates {
                    if dialed >= budget {
                        break;
                    }
                    if is_self_listen_addr(&state, &cand).await {
                        continue;
                    }
                    if !is_connected_to_addr(&state, &cand).await {
                        spawn_connect_peer(cand, state.clone());
                        dialed += 1;
                    }
                }
            }

            // 3. Catch up if any peer reports a higher height or diverging tip.
            let (local_height, local_tip, locator) = {
                let c = state.chain.read().await;
                (c.height(), c.tip_hash(), c.block_locator())
            };
            let peer_targets: Vec<mpsc::Sender<NetMessage>> = {
                let peers = state.peers.read().await;
                peers
                    .values()
                    .filter(|p| {
                        p.best_height > local_height
                            || (p.best_height == local_height
                                && p.tip_hash != local_tip
                                && p.best_height > 0)
                    })
                    .map(|p| p.tx.clone())
                    .collect()
            };
            for tx in peer_targets {
                let _ = tx.try_send(NetMessage::GetHeaders {
                    locator: locator.clone(),
                    stop_hash: Hash256::ZERO,
                });
            }
        }
    })
}

async fn is_self_listen_addr(state: &NodeState, candidate: &str) -> bool {
    state.is_self_addr(candidate).await
}

async fn is_connected_to_addr(state: &NodeState, target: &str) -> bool {
    let peers = state.peers.read().await;
    peers.values().any(|p| {
        p.dialed_target.as_deref() == Some(target)
            || p.remote_addr.to_string() == target
            || p.listen_addr.as_deref() == Some(target)
    })
}

/// Spawn an outbound connection to `addr_str`.
pub fn spawn_connect_peer(addr_str: String, state: NodeState) {
    tokio::spawn(async move {
        let _ = connect_peer_once(&addr_str, state).await;
    });
}

/// Connect directly to `addr_str` (supports IPv4:port, [IPv6]:port, and DNS host:port)
/// and spawn its P2P session loop if TCP connect succeeds.
pub async fn connect_peer_once(addr_str: &str, state: NodeState) -> std::io::Result<()> {
    if state.is_self_addr(addr_str).await {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to dial self address",
        ));
    }
    let stream = tokio::select! {
        _ = state.shutdown_notify.notified() => {
            return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "node shutting down"));
        }
        res = time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr_str)) => {
            res.map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))??
        }
    };
    let remote_addr = stream.peer_addr()?;
    if state.is_banned(remote_addr.ip()).await {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "peer IP is temporarily banned",
        ));
    }
    if state.is_self_addr(&remote_addr.to_string()).await {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "resolved peer address matches local listener",
        ));
    }
    {
        let mut addrs = state.known_addrs.write().await;
        if addrs.len() < MAX_KNOWN_ADDRS && !remote_addr.ip().is_unspecified() {
            addrs.insert(remote_addr.to_string());
        }
    }
    let target_owned = addr_str.to_string();
    tokio::spawn(async move {
        handle_connection(stream, remote_addr, Some(target_owned), true, state).await;
    });
    Ok(())
}

/// Build our `Version` handshake message advertising our ML-DSA-65 node identity.
async fn build_version_msg(state: &NodeState) -> NetMessage {
    let (genesis_hash, best_height, tip_hash) = {
        let chain = state.chain.read().await;
        (chain.genesis_hash(), chain.height(), chain.tip_hash())
    };
    NetMessage::Version {
        protocol_version: PROTOCOL_VERSION,
        network: state.network,
        genesis_hash,
        user_agent: USER_AGENT.to_string(),
        best_height,
        tip_hash,
        listen_port: state.listen_port(),
        nonce: state.node_nonce,
        pq_pubkey_hex: hex::encode(&state.pq_tls.pq_pubkey_bytes),
        pq_peer_id: state.pq_tls.pq_peer_id,
    }
}

/// Upgrade raw TCP stream according to `state.p2p_security` (`PqStrict` TLS 1.3 `X25519MLKEM768`
/// by default; zero silent downgrade to classical TLS or plaintext).
async fn handle_connection(
    stream: TcpStream,
    remote_addr: SocketAddr,
    dialed_target: Option<String>,
    is_outbound: bool,
    state: NodeState,
) {
    if state.is_shutting_down() {
        return;
    }
    if state.is_banned(remote_addr.ip()).await {
        return;
    }
    if !state.can_accept_peer(remote_addr.ip(), is_outbound).await {
        return;
    }

    let genesis_hash = state.chain.read().await.genesis_hash();
    match state.p2p_security {
        P2pSecurityMode::PqStrict => {
            if is_outbound {
                let tls_res = tokio::select! {
                    _ = state.shutdown_notify.notified() => return,
                    res = time::timeout(
                        HANDSHAKE_TIMEOUT,
                        state.pq_tls.connect(stream, state.network, genesis_hash),
                    ) => res,
                };
                let Ok(Ok((tls_stream, binding))) = tls_res else {
                    return;
                };
                let (reader, writer) = tokio::io::split(tls_stream);
                run_peer_session(
                    reader,
                    writer,
                    remote_addr,
                    dialed_target,
                    true,
                    Some(binding),
                    state,
                )
                .await;
            } else {
                let tls_res = tokio::select! {
                    _ = state.shutdown_notify.notified() => return,
                    res = time::timeout(
                        HANDSHAKE_TIMEOUT,
                        state.pq_tls.accept(stream, state.network, genesis_hash),
                    ) => res,
                };
                let Ok(Ok((tls_stream, binding))) = tls_res else {
                    state.record_handshake_failure(remote_addr.ip()).await;
                    return;
                };
                let (reader, writer) = tokio::io::split(tls_stream);
                run_peer_session(
                    reader,
                    writer,
                    remote_addr,
                    None,
                    false,
                    Some(binding),
                    state,
                )
                .await;
            }
        }
        P2pSecurityMode::InsecurePlaintextTestOnly => {
            let (reader, writer) = stream.into_split();
            run_peer_session(
                reader,
                writer,
                remote_addr,
                dialed_target,
                is_outbound,
                None,
                state,
            )
            .await;
        }
    }
}

/// Run the authenticated P2P protocol session over either a verified `X25519MLKEM768` TLS 1.3
/// stream (with mandatory ML-DSA-65 mutual `PeerAuth`) or an explicit test-only plaintext stream.
async fn run_peer_session<R, W>(
    mut reader: R,
    mut writer: W,
    remote_addr: SocketAddr,
    dialed_target: Option<String>,
    is_outbound: bool,
    tls_binding: Option<TlsChannelBinding>,
    state: NodeState,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let magic = state.network.magic();
    let local_genesis = state.chain.read().await.genesis_hash();

    // --- 1. Version Exchange ---
    let our_version = build_version_msg(&state).await;
    if write_frame(&mut writer, magic, &our_version).await.is_err() {
        return;
    }

    let (
        peer_proto,
        peer_net,
        peer_genesis,
        peer_agent,
        peer_height,
        peer_tip,
        peer_listen_port,
        peer_nonce,
        peer_pq_pubkey_hex,
        peer_pq_id,
    ) = match read_frame(&mut reader, magic, HANDSHAKE_TIMEOUT).await {
        Ok(NetMessage::Version {
            protocol_version,
            network,
            genesis_hash,
            user_agent,
            best_height,
            tip_hash,
            listen_port,
            nonce,
            pq_pubkey_hex,
            pq_peer_id,
        }) => (
            protocol_version,
            network,
            genesis_hash,
            user_agent,
            best_height,
            tip_hash,
            listen_port,
            nonce,
            pq_pubkey_hex,
            pq_peer_id,
        ),
        _ => return,
    };

    if peer_nonce == state.node_nonce {
        // Discovered our own LAN/WAN IP — remember it so we never redial ourselves.
        if is_outbound {
            state.record_self_addr(remote_addr.to_string()).await;
            if let Some(ref target) = dialed_target {
                state.record_self_addr(target.clone()).await;
            }
        }
        return;
    }
    if peer_proto != PROTOCOL_VERSION || peer_net != state.network || peer_genesis != local_genesis
    {
        return;
    }

    // Validate peer's ML-DSA-65 identity key & peer ID binding (strict canonical lowercase hex).
    if peer_pq_pubkey_hex.len() != ML_DSA_65_PK_LEN * 2 || !is_lower_hex(&peer_pq_pubkey_hex) {
        state.record_handshake_failure(remote_addr.ip()).await;
        return;
    }
    let Ok(peer_pq_pk) = hex::decode(&peer_pq_pubkey_hex) else {
        state.record_handshake_failure(remote_addr.ip()).await;
        return;
    };
    let derived_peer_id = compute_pq_peer_id(&peer_pq_pk);
    if derived_peer_id == state.pq_tls.pq_peer_id {
        if is_outbound {
            state.record_self_addr(remote_addr.to_string()).await;
        }
        return;
    }
    if derived_peer_id != peer_pq_id {
        state.record_handshake_failure(remote_addr.ip()).await;
        return;
    }

    // Reject duplicate connection to the same remote node nonce or PQ peer ID.
    {
        let peers = state.peers.read().await;
        if peers
            .values()
            .any(|p| p.peer_nonce == peer_nonce || p.pq_peer_id == derived_peer_id)
        {
            return;
        }
    }

    // --- 2. Mutual NIST FIPS 204 ML-DSA-65 Peer Authentication over Transcript ---
    let (exporter_secret, init_cert, resp_cert, init_nonce, resp_nonce, init_pk, resp_pk, kx_name) =
        if let Some(binding) = &tls_binding {
            if is_outbound {
                (
                    binding.exporter_secret,
                    binding.local_cert_sha256,
                    binding.peer_cert_sha256,
                    state.node_nonce,
                    peer_nonce,
                    state.pq_tls.pq_pubkey_bytes.as_slice(),
                    peer_pq_pk.as_slice(),
                    binding.negotiated_kx.clone(),
                )
            } else {
                (
                    binding.exporter_secret,
                    binding.peer_cert_sha256,
                    binding.local_cert_sha256,
                    peer_nonce,
                    state.node_nonce,
                    peer_pq_pk.as_slice(),
                    state.pq_tls.pq_pubkey_bytes.as_slice(),
                    binding.negotiated_kx.clone(),
                )
            }
        } else {
            // Explicit test-only plaintext mode (never permitted on Mainnet or PqStrict).
            if state.p2p_security == P2pSecurityMode::PqStrict {
                return;
            }
            if is_outbound {
                (
                    [0u8; 32],
                    [0u8; 32],
                    [0u8; 32],
                    state.node_nonce,
                    peer_nonce,
                    state.pq_tls.pq_pubkey_bytes.as_slice(),
                    peer_pq_pk.as_slice(),
                    "INSECURE-PLAINTEXT-TEST".to_string(),
                )
            } else {
                (
                    [0u8; 32],
                    [0u8; 32],
                    [0u8; 32],
                    peer_nonce,
                    state.node_nonce,
                    peer_pq_pk.as_slice(),
                    state.pq_tls.pq_pubkey_bytes.as_slice(),
                    "INSECURE-PLAINTEXT-TEST".to_string(),
                )
            }
        };

    let (our_role, peer_role): (&[u8], &[u8]) = if is_outbound {
        (b"initiator", b"responder")
    } else {
        (b"responder", b"initiator")
    };

    let our_transcript = compute_pq_handshake_transcript(
        our_role,
        state.network,
        local_genesis,
        PROTOCOL_VERSION,
        &exporter_secret,
        &init_cert,
        &resp_cert,
        init_nonce,
        resp_nonce,
        init_pk,
        resp_pk,
    );
    let peer_transcript = compute_pq_handshake_transcript(
        peer_role,
        state.network,
        local_genesis,
        PROTOCOL_VERSION,
        &exporter_secret,
        &init_cert,
        &resp_cert,
        init_nonce,
        resp_nonce,
        init_pk,
        resp_pk,
    );

    let auth_ctx = pq_auth_context(state.network);
    let Ok(our_sig) = state
        .pq_tls
        .pq_identity
        .sign_with_context(&our_transcript, &auth_ctx)
    else {
        return;
    };
    if write_frame(
        &mut writer,
        magic,
        &NetMessage::PeerAuth {
            signature_hex: hex::encode(our_sig),
        },
    )
    .await
    .is_err()
    {
        return;
    }

    let peer_sig_hex = match read_frame(&mut reader, magic, HANDSHAKE_TIMEOUT).await {
        Ok(NetMessage::PeerAuth { signature_hex }) => signature_hex,
        _ => {
            state.record_handshake_failure(remote_addr.ip()).await;
            return;
        }
    };
    if peer_sig_hex.len() != ML_DSA_65_SIG_LEN * 2 || !is_lower_hex(&peer_sig_hex) {
        state.record_handshake_failure(remote_addr.ip()).await;
        return;
    }
    let Ok(peer_sig_bytes) = hex::decode(&peer_sig_hex) else {
        state.record_handshake_failure(remote_addr.ip()).await;
        return;
    };
    if ml_dsa_65_verify(&peer_pq_pk, &peer_transcript, &auth_ctx, &peer_sig_bytes).is_err() {
        // Forged ML-DSA-65 PeerAuth (impersonation or MITM) -> reject immediately!
        state.record_handshake_failure(remote_addr.ip()).await;
        return;
    }
    // Application-layer replay defense: a verified PeerAuth transcript may only ever be used once.
    if !state
        .seen_auth_transcripts
        .write()
        .await
        .insert(peer_transcript)
    {
        state.record_handshake_failure(remote_addr.ip()).await;
        return;
    }

    // --- 3. VerAck ---
    if write_frame(&mut writer, magic, &NetMessage::VerAck)
        .await
        .is_err()
    {
        return;
    }
    match read_frame(&mut reader, magic, HANDSHAKE_TIMEOUT).await {
        Ok(NetMessage::VerAck) => {}
        _ => return,
    }

    // Re-check connection limits right before registering to avoid race over-subscription.
    if !state.can_accept_peer(remote_addr.ip(), is_outbound).await {
        return;
    }

    // --- 4. Register Authenticated PQ Peer ---
    let peer_id = state.next_peer_id.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::channel::<NetMessage>(PEER_CHANNEL_CAPACITY);
    let listen_addr = if peer_listen_port > 0 && !remote_addr.ip().is_unspecified() {
        // Properly formats both IPv4 (`192.168.1.10:29333`) and IPv6 (`[2001:db8::1]:29333`).
        let addr = SocketAddr::new(remote_addr.ip(), peer_listen_port).to_string();
        let mut known = state.known_addrs.write().await;
        if known.len() < MAX_KNOWN_ADDRS {
            known.insert(addr.clone());
        }
        Some(addr)
    } else {
        None
    };

    let handle = PeerHandle {
        id: peer_id,
        remote_addr,
        dialed_target,
        listen_addr,
        outbound: is_outbound,
        user_agent: peer_agent,
        peer_nonce,
        pq_peer_id: derived_peer_id,
        tls_kx_group: kx_name,
        best_height: peer_height,
        tip_hash: peer_tip,
        tx: tx.clone(),
        known_inv: BoundedHashSet::new(MAX_PEER_KNOWN_INV),
        misbehavior_score: 0,
        bytes_received: 0,
        messages_received: 0,
        connected_at: Instant::now(),
    };
    state.peers.write().await.insert(peer_id, handle);

    // --- 5. Kick off peer discovery, headers-first sync, and mempool sync ---
    let _ = tx.try_send(NetMessage::GetAddr);
    let (local_height, local_tip, locator) = {
        let chain = state.chain.read().await;
        (chain.height(), chain.tip_hash(), chain.block_locator())
    };
    if peer_height > local_height || peer_tip != local_tip {
        let _ = tx.try_send(NetMessage::GetHeaders {
            locator,
            stop_hash: Hash256::ZERO,
        });
    }
    let _ = tx.try_send(NetMessage::Mempool);

    // --- 6. Spawn Dedicated Writer Task ---
    let writer_state = state.clone();
    let writer_handle = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if writer_state.is_shutting_down() {
                break;
            }
            if write_frame(&mut writer, magic, &msg).await.is_err() {
                break;
            }
        }
    });

    // --- 7. Main Inbound Message Loop with Keepalive, Bandwidth & Rate Limiting ---
    let mut limiter = RateLimiter::new();
    let mut ping_ticker = time::interval(PING_INTERVAL);
    ping_ticker.tick().await;

    loop {
        if state.is_shutting_down() {
            break;
        }
        tokio::select! {
            _ = state.shutdown_notify.notified() => {
                break;
            }
            _ = ping_ticker.tick() => {
                let nonce = rand::random::<u64>();
                if tx.try_send(NetMessage::Ping(nonce)).is_err() {
                    break;
                }
            }
            frame = read_frame_with_size(&mut reader, magic, IDLE_READ_TIMEOUT) => {
                let (msg, wire_bytes) = match frame {
                    Ok(pair) => pair,
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::InvalidData {
                            let _ = state.record_misbehavior(peer_id, 50).await;
                        }
                        break;
                    }
                };
                {
                    let mut peers = state.peers.write().await;
                    if let Some(p) = peers.get_mut(&peer_id) {
                        p.bytes_received = p.bytes_received.saturating_add(wire_bytes as u64);
                        p.messages_received = p.messages_received.saturating_add(1);
                    }
                }
                if !limiter.check(wire_bytes) {
                    if state.record_misbehavior(peer_id, 25).await {
                        break;
                    }
                    continue;
                }
                if !handle_peer_message(peer_id, msg, &tx, &state).await {
                    break;
                }
            }
        }
    }

    writer_handle.abort();
    state.peers.write().await.remove(&peer_id);
}

/// Process a single authenticated P2P message. Returns `false` if the peer should be disconnected.
async fn handle_peer_message(
    peer_id: u64,
    msg: NetMessage,
    tx: &mpsc::Sender<NetMessage>,
    state: &NodeState,
) -> bool {
    match msg {
        NetMessage::Ping(nonce) => {
            let _ = tx.try_send(NetMessage::Pong(nonce));
        }
        NetMessage::Pong(_) => {}
        NetMessage::GetAddr => {
            let requester_is_loopback = state
                .peers
                .read()
                .await
                .get(&peer_id)
                .is_some_and(|p| p.remote_addr.ip().is_loopback());
            let mut addrs: Vec<String> = Vec::new();
            if let Some(ext) = state.external_addr.read().await.clone() {
                addrs.push(ext);
            }
            {
                let known = state.known_addrs.read().await;
                for a in known.iter() {
                    if addrs.len() >= MAX_ADDR_PER_MSG {
                        break;
                    }
                    // Never advertise unroutable wildcard addresses, and never leak 127.0.0.1/::1
                    // to remote LAN/WAN peers.
                    if let Ok(sa) = a.parse::<SocketAddr>() {
                        if sa.ip().is_unspecified() {
                            continue;
                        }
                        if !requester_is_loopback && sa.ip().is_loopback() {
                            continue;
                        }
                    }
                    if !addrs.contains(a) {
                        addrs.push(a.clone());
                    }
                }
            }
            let _ = tx.try_send(NetMessage::Addr(addrs));
        }
        NetMessage::Addr(addrs) => {
            let mut new_candidates = Vec::new();
            for a in addrs {
                let Ok(sa) = a.parse::<SocketAddr>() else {
                    continue;
                };
                if sa.ip().is_unspecified() || is_self_listen_addr(state, &a).await {
                    continue;
                }
                let mut known = state.known_addrs.write().await;
                if known.len() >= MAX_KNOWN_ADDRS {
                    break;
                }
                if known.insert(a.clone()) {
                    new_candidates.push(a);
                }
            }
            let outbound_count = state
                .peers
                .read()
                .await
                .values()
                .filter(|p| p.outbound)
                .count();
            if outbound_count < MAX_OUTBOUND_PEERS {
                let budget = MAX_OUTBOUND_PEERS - outbound_count;
                for candidate in new_candidates.into_iter().take(budget) {
                    if !is_connected_to_addr(state, &candidate).await {
                        spawn_connect_peer(candidate, state.clone());
                    }
                }
            }
        }
        NetMessage::GetHeaders { locator, stop_hash } => {
            let headers = {
                let chain = state.chain.read().await;
                chain.headers_after_locator(&locator, stop_hash, MAX_HEADERS_PER_MSG)
            };
            let _ = tx.try_send(NetMessage::Headers(headers));
        }
        NetMessage::Headers(headers) => {
            if headers.is_empty() {
                return true;
            }
            let batch_len = headers.len();
            let mut missing_blocks = Vec::new();
            let now = crate::node::unix_now();
            let mut bad_header = false;
            let mut highest_seen: Option<(u64, Hash256)> = None;
            {
                let mut chain = state.chain.write().await;
                for hdr in headers {
                    let hash = hdr.hash();
                    if !chain.contains_header(&hash) {
                        match chain.add_header(hdr, now) {
                            Ok(entry) => {
                                highest_seen = Some((entry.height, entry.hash));
                            }
                            Err(_) => {
                                bad_header = true;
                                break;
                            }
                        }
                    } else if let Some(entry) = chain.get_entry(&hash) {
                        highest_seen = Some((entry.height, entry.hash));
                    }
                    if !chain.contains_block(&hash) {
                        missing_blocks.push(InvItem {
                            kind: InvType::Block,
                            hash,
                        });
                    }
                }
            }
            if bad_header {
                if state.record_misbehavior(peer_id, 50).await {
                    return false;
                }
                return true;
            }
            if let Some((h, hash)) = highest_seen {
                let mut peers = state.peers.write().await;
                if let Some(p) = peers.get_mut(&peer_id) {
                    if h > p.best_height {
                        p.best_height = h;
                        p.tip_hash = hash;
                    }
                }
            }
            if !missing_blocks.is_empty() {
                let _ = tx.try_send(NetMessage::GetData(missing_blocks));
            }
            if batch_len >= MAX_HEADERS_PER_MSG {
                let locator = state.chain.read().await.block_locator();
                let _ = tx.try_send(NetMessage::GetHeaders {
                    locator,
                    stop_hash: Hash256::ZERO,
                });
            }
        }
        NetMessage::Inv(items) => {
            let mut unseen_items = Vec::new();
            {
                let mut peers = state.peers.write().await;
                if let Some(p) = peers.get_mut(&peer_id) {
                    for item in items {
                        if p.known_inv.insert(item.hash) {
                            unseen_items.push(item);
                        }
                    }
                }
            }
            if unseen_items.is_empty() {
                return true;
            }
            let mut wanted = Vec::new();
            let chain = state.chain.read().await;
            let mp = state.mempool.read().await;
            for item in unseen_items {
                let have = match item.kind {
                    InvType::Block => {
                        chain.contains_block(&item.hash) || chain.is_invalid(&item.hash)
                    }
                    InvType::Tx => {
                        mp.contains(&item.hash) || chain.find_transaction(&item.hash).is_some()
                    }
                };
                if !have {
                    wanted.push(item);
                }
            }
            if !wanted.is_empty() {
                let _ = tx.try_send(NetMessage::GetData(wanted));
            }
        }
        NetMessage::GetData(items) => {
            let mut not_found = Vec::new();
            for item in items {
                match item.kind {
                    InvType::Block => {
                        let block_opt = state.chain.read().await.get_block(&item.hash).cloned();
                        if let Some(block) = block_opt {
                            let _ = tx.try_send(NetMessage::Block(block));
                        } else {
                            not_found.push(item);
                        }
                    }
                    InvType::Tx => {
                        let tx_opt = state
                            .mempool
                            .read()
                            .await
                            .get(&item.hash)
                            .map(|e| e.tx.clone());
                        if let Some(transaction) = tx_opt {
                            let _ = tx.try_send(NetMessage::Tx(transaction));
                        } else {
                            not_found.push(item);
                        }
                    }
                }
            }
            if !not_found.is_empty() {
                let _ = tx.try_send(NetMessage::NotFound(not_found));
            }
        }
        NetMessage::NotFound(_) => {}
        NetMessage::Block(block) => {
            let hash = block.hash();
            {
                let mut peers = state.peers.write().await;
                if let Some(p) = peers.get_mut(&peer_id) {
                    p.known_inv.insert(hash);
                }
            }
            if state.chain.read().await.contains_block(&hash) {
                return true;
            }
            match state.submit_block(block, Some(peer_id)).await {
                Ok(AddBlockOutcome::Orphan { .. }) => {
                    let locator = state.chain.read().await.block_locator();
                    let _ = tx.try_send(NetMessage::GetHeaders {
                        locator,
                        stop_hash: hash,
                    });
                }
                Ok(AddBlockOutcome::Extended { height, .. })
                | Ok(AddBlockOutcome::Reorganized {
                    new_height: height, ..
                }) => {
                    let mut peers = state.peers.write().await;
                    if let Some(p) = peers.get_mut(&peer_id) {
                        if height > p.best_height {
                            p.best_height = height;
                            p.tip_hash = hash;
                        }
                    }
                }
                Ok(AddBlockOutcome::SideBranch { .. }) | Ok(AddBlockOutcome::Duplicate) => {}
                Err(_) => {
                    if state.record_misbehavior(peer_id, 50).await {
                        return false;
                    }
                }
            }
        }
        NetMessage::Tx(transaction) => {
            let txid = transaction.txid();
            {
                let mut peers = state.peers.write().await;
                if let Some(p) = peers.get_mut(&peer_id) {
                    p.known_inv.insert(txid);
                }
            }
            if state.mempool.read().await.contains(&txid)
                || state.chain.read().await.find_transaction(&txid).is_some()
            {
                return true;
            }
            if state
                .submit_transaction(transaction, Some(peer_id))
                .await
                .is_err()
                && state.record_misbehavior(peer_id, 10).await
            {
                return false;
            }
        }
        NetMessage::Mempool => {
            let txids = state.mempool.read().await.txids();
            if !txids.is_empty() {
                let items: Vec<InvItem> = txids
                    .into_iter()
                    .take(crate::protocol::MAX_INV_ITEMS)
                    .map(|hash| InvItem {
                        kind: InvType::Tx,
                        hash,
                    })
                    .collect();
                let _ = tx.try_send(NetMessage::Inv(items));
            }
        }
        NetMessage::Version { .. } | NetMessage::PeerAuth { .. } | NetMessage::VerAck => {
            if state.record_misbehavior(peer_id, 20).await {
                return false;
            }
        }
    }
    true
}
