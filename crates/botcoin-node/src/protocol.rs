use botcoin_core::{sha256d, Block, BlockHeader, Hash256, Network, Transaction};
use serde::{Deserialize, Serialize};
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

/// Current BotCoin P2P protocol version (v2 = PQ TLS 1.3 X25519MLKEM768 + ML-DSA-65 PeerAuth).
pub const PROTOCOL_VERSION: u32 = 2;

/// User agent advertised during P2P `version` handshake.
pub const USER_AGENT: &str = "/BotCoin:0.3.0-PQ/";

/// Binary P2P frame header size: magic (4) + command (12) + length (4) + checksum (4) = 24 bytes.
pub const FRAME_HEADER_SIZE: usize = 24;

/// Maximum serialized P2P payload size (6 MiB) — sized to carry a 2 MiB canonical PQ block
/// (JSON hex witnesses) while still strictly bounded before allocation to prevent OOM DoS.
pub const MAX_P2P_PAYLOAD_SIZE: usize = 6 * 1024 * 1024;

/// Per-message collection caps (anti-DoS).
pub const MAX_INV_ITEMS: usize = 500;
pub const MAX_HEADERS_PER_MSG: usize = 500;
pub const MAX_ADDR_PER_MSG: usize = 64;
pub const MAX_LOCATOR_HASHES: usize = 64;

/// Read/write timeout for a single P2P frame.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InvType {
    Tx,
    Block,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InvItem {
    pub kind: InvType,
    pub hash: Hash256,
}

/// Typed BotCoin P2P protocol messages transported inside authenticated binary frames
/// over TLS 1.3 `X25519MLKEM768` (`PqStrict` default).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum NetMessage {
    Version {
        protocol_version: u32,
        network: Network,
        genesis_hash: Hash256,
        user_agent: String,
        best_height: u64,
        tip_hash: Hash256,
        listen_port: u16,
        nonce: u64,
        /// Lowercase hex-encoded 1,952-byte FIPS 204 ML-DSA-65 node identity public key.
        #[serde(default)]
        pq_pubkey_hex: String,
        /// 256-bit PQ Peer ID (`SHA256d("BotCoin-PeerId-v1" || pq_pubkey)`).
        #[serde(default)]
        pq_peer_id: Hash256,
    },
    /// Mutual Post-Quantum ML-DSA-65 signature authenticating the complete TLS 1.3 + P2P handshake transcript.
    PeerAuth {
        signature_hex: String,
    },
    VerAck,
    Ping(u64),
    Pong(u64),
    GetAddr,
    Addr(Vec<String>),
    GetHeaders {
        locator: Vec<Hash256>,
        stop_hash: Hash256,
    },
    Headers(Vec<BlockHeader>),
    Inv(Vec<InvItem>),
    GetData(Vec<InvItem>),
    NotFound(Vec<InvItem>),
    Block(Block),
    Tx(Transaction),
    Mempool,
}

impl NetMessage {
    pub fn command_name(&self) -> &'static str {
        match self {
            NetMessage::Version { .. } => "version",
            NetMessage::PeerAuth { .. } => "peerauth",
            NetMessage::VerAck => "verack",
            NetMessage::Ping(_) => "ping",
            NetMessage::Pong(_) => "pong",
            NetMessage::GetAddr => "getaddr",
            NetMessage::Addr(_) => "addr",
            NetMessage::GetHeaders { .. } => "getheaders",
            NetMessage::Headers(_) => "headers",
            NetMessage::Inv(_) => "inv",
            NetMessage::GetData(_) => "getdata",
            NetMessage::NotFound(_) => "notfound",
            NetMessage::Block(_) => "block",
            NetMessage::Tx(_) => "tx",
            NetMessage::Mempool => "mempool",
        }
    }

    /// Enforce strict message-level bounds before handling.
    pub fn validate_bounds(&self) -> Result<(), String> {
        match self {
            NetMessage::Addr(addrs) => {
                if addrs.len() > MAX_ADDR_PER_MSG {
                    return Err(format!("too many addr entries ({})", addrs.len()));
                }
                if addrs.iter().any(|a| a.len() > 64) {
                    return Err("addr entry exceeds 64 bytes".into());
                }
            }
            NetMessage::GetHeaders { locator, .. } if locator.len() > MAX_LOCATOR_HASHES => {
                return Err(format!("locator too long ({})", locator.len()));
            }
            NetMessage::Headers(h) if h.len() > MAX_HEADERS_PER_MSG => {
                return Err(format!("too many headers ({})", h.len()));
            }
            NetMessage::Inv(items) | NetMessage::GetData(items) | NetMessage::NotFound(items)
                if items.len() > MAX_INV_ITEMS =>
            {
                return Err(format!("too many inventory items ({})", items.len()));
            }
            NetMessage::Version {
                user_agent,
                pq_pubkey_hex,
                ..
            } => {
                if user_agent.len() > 128 {
                    return Err("user_agent exceeds 128 bytes".into());
                }
                if pq_pubkey_hex.len() > botcoin_core::ML_DSA_65_PK_LEN * 2 {
                    return Err("pq_pubkey_hex exceeds ML-DSA-65 public key size".into());
                }
            }
            NetMessage::PeerAuth { signature_hex }
                if signature_hex.len() > botcoin_core::ML_DSA_65_SIG_LEN * 2 =>
            {
                return Err("peerauth signature_hex exceeds ML-DSA-65 signature size".into());
            }
            _ => {}
        }
        Ok(())
    }
}

/// Encode `msg` into a 24-byte binary header (`magic | cmd | len | checksum`) + payload.
pub fn encode_frame(magic: [u8; 4], msg: &NetMessage) -> io::Result<Vec<u8>> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if payload.len() > MAX_P2P_PAYLOAD_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("outgoing payload {} exceeds max frame size", payload.len()),
        ));
    }
    let checksum = sha256d(&payload);
    let mut cmd = [0u8; 12];
    let cmd_bytes = msg.command_name().as_bytes();
    let copy_len = cmd_bytes.len().min(12);
    cmd[..copy_len].copy_from_slice(&cmd_bytes[..copy_len]);

    let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + payload.len());
    frame.extend_from_slice(&magic);
    frame.extend_from_slice(&cmd);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&checksum[..4]);
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Parse and strictly validate a raw byte slice containing one framed P2P message.
/// Guaranteed panic-free and bounded-memory (also directly exercised by fuzz targets).
pub fn decode_frame_slice(expected_magic: [u8; 4], bytes: &[u8]) -> io::Result<NetMessage> {
    if bytes.len() < FRAME_HEADER_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated p2p frame header",
        ));
    }
    let header = &bytes[..FRAME_HEADER_SIZE];
    let magic: [u8; 4] = header[0..4].try_into().unwrap();
    if magic != expected_magic {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "network magic mismatch: got {:02x?}, expected {:02x?}",
                magic, expected_magic
            ),
        ));
    }
    let cmd_end = header[4..16].iter().position(|&b| b == 0).unwrap_or(12);
    let cmd = std::str::from_utf8(&header[4..4 + cmd_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-ASCII command header"))?;
    // Ensure trailing padding bytes after NUL are all zero (canonical header check).
    if header[4 + cmd_end..16].iter().any(|&b| b != 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-zero padding in command header",
        ));
    }

    let payload_len = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    if payload_len > MAX_P2P_PAYLOAD_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "payload size {} exceeds limit {}",
                payload_len, MAX_P2P_PAYLOAD_SIZE
            ),
        ));
    }
    let expected_total = FRAME_HEADER_SIZE
        .checked_add(payload_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    if bytes.len() < expected_total {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated p2p payload",
        ));
    }
    let payload = &bytes[FRAME_HEADER_SIZE..expected_total];
    let expected_checksum: [u8; 4] = header[20..24].try_into().unwrap();
    let actual_checksum = sha256d(payload);
    if actual_checksum[..4] != expected_checksum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "p2p frame checksum mismatch",
        ));
    }

    let msg: NetMessage = serde_json::from_slice(payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad payload: {e}")))?;
    if msg.command_name() != cmd {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "command mismatch: header '{cmd}' vs payload '{}'",
                msg.command_name()
            ),
        ));
    }
    msg.validate_bounds()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(msg)
}

/// Write a framed P2P message with timeout.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    magic: [u8; 4],
    msg: &NetMessage,
) -> io::Result<()> {
    let frame = encode_frame(magic, msg)?;
    timeout(IO_TIMEOUT, async {
        writer.write_all(&frame).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "p2p write timed out"))?
}

/// Read and strictly validate a framed P2P message, returning `(message, total_wire_bytes)`.
pub async fn read_frame_with_size<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_magic: [u8; 4],
    read_timeout: Duration,
) -> io::Result<(NetMessage, usize)> {
    let mut header = [0u8; FRAME_HEADER_SIZE];
    timeout(read_timeout, reader.read_exact(&mut header))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "p2p read timed out"))??;

    let magic: [u8; 4] = header[0..4].try_into().unwrap();
    if magic != expected_magic {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "network magic mismatch: got {:02x?}, expected {:02x?}",
                magic, expected_magic
            ),
        ));
    }

    let payload_len = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    if payload_len > MAX_P2P_PAYLOAD_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "payload size {} exceeds limit {}",
                payload_len, MAX_P2P_PAYLOAD_SIZE
            ),
        ));
    }

    let total_bytes = FRAME_HEADER_SIZE + payload_len;
    let mut full = vec![0u8; total_bytes];
    full[..FRAME_HEADER_SIZE].copy_from_slice(&header);
    timeout(
        IO_TIMEOUT,
        reader.read_exact(&mut full[FRAME_HEADER_SIZE..]),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "p2p payload read timed out"))??;

    let msg = decode_frame_slice(expected_magic, &full)?;
    Ok((msg, total_bytes))
}

/// Convenience wrapper returning only the decoded `NetMessage`.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_magic: [u8; 4],
    read_timeout: Duration,
) -> io::Result<NetMessage> {
    let (msg, _) = read_frame_with_size(reader, expected_magic, read_timeout).await?;
    Ok(msg)
}
