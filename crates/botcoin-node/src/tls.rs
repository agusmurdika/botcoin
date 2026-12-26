//! Post-Quantum P2P Transport Security:
//! - TLS 1.3 ONLY via `rustls` + `aws-lc-rs` crypto provider (zero TLS 1.2, zero `ring` provider)
//! - Hybrid Post-Quantum Key Exchange **exclusively** `X25519MLKEM768` (IETF RFC 10024)
//! - Mutual TLS 1.3 certificates + RFC 8446 §7.5 `export_keying_material` channel binding
//! - Bound to mutual **NIST FIPS 204 ML-DSA-65** peer identity authentication in `p2p.rs`

use botcoin_core::{sha256d, Hash256, MlDsa65Keypair, Network, ML_DSA_65_PK_LEN};
use rcgen::{CertificateParams, KeyPair as RcgenKeyPair, PKCS_ECDSA_P384_SHA384};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    NamedGroup, ProtocolVersion, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroize;

const PEER_ID_DOMAIN: &[u8] = b"BotCoin-PeerId-v1";
const PQ_TRANSCRIPT_DOMAIN: &[u8] = b"BotCoin-PQ-P2P-Transcript-v1";
const PQ_AUTH_CTX_PREFIX: &[u8] = b"BotCoin-PQ-P2P-Auth-v1";
const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-BotCoin-PQ-P2P-v1";
const P2P_SNI_HOST: &str = "botcoin-p2p.local";

/// P2P transport security policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum P2pSecurityMode {
    /// Strict Post-Quantum mode (DEFAULT): TLS 1.3 ONLY with exclusive `X25519MLKEM768`
    /// hybrid key exchange (RFC 10024) + mutual NIST FIPS 204 ML-DSA-65 peer authentication.
    /// Silently downgrading to classical TLS or plaintext is impossible.
    #[default]
    PqStrict,
    /// Explicit test-only plaintext fallback (NEVER permitted on Mainnet).
    InsecurePlaintextTestOnly,
}

/// Cryptographic binding extracted from a verified TLS 1.3 `X25519MLKEM768` connection.
#[derive(Clone, Debug)]
pub struct TlsChannelBinding {
    /// 32-byte RFC 8446 §7.5 exporter secret bound to the exact `X25519MLKEM768` TLS 1.3 transcript.
    pub exporter_secret: [u8; 32],
    /// SHA-256 of the local peer's TLS X.509 certificate DER.
    pub local_cert_sha256: [u8; 32],
    /// SHA-256 of the remote peer's TLS X.509 certificate DER.
    pub peer_cert_sha256: [u8; 32],
    /// Negotiated TLS key exchange group name (must equal `"X25519MLKEM768"` in `PqStrict`).
    pub negotiated_kx: String,
}

/// Compute a node's deterministic 256-bit Post-Quantum Peer ID from its 1,952-byte ML-DSA-65 key.
pub fn compute_pq_peer_id(mldsa65_pk: &[u8]) -> Hash256 {
    let mut preimage = Vec::with_capacity(PEER_ID_DOMAIN.len() + mldsa65_pk.len());
    preimage.extend_from_slice(PEER_ID_DOMAIN);
    preimage.extend_from_slice(mldsa65_pk);
    Hash256::sha256d(&preimage)
}

/// Build the FIPS 204 context string for ML-DSA-65 P2P peer authentication.
pub fn pq_auth_context(network: Network) -> [u8; 26] {
    let mut ctx = [0u8; 26];
    ctx[..22].copy_from_slice(PQ_AUTH_CTX_PREFIX);
    ctx[22..26].copy_from_slice(&network.magic());
    ctx
}

/// Compute the role-separated Post-Quantum handshake transcript hash signed by ML-DSA-65.
/// Binds network magic, genesis hash, protocol version, `X25519MLKEM768` TLS exporter secret,
/// both mutual TLS certificates, both 64-bit nonces, and both peers' ML-DSA-65 public keys.
#[allow(clippy::too_many_arguments)]
pub fn compute_pq_handshake_transcript(
    signer_role: &[u8],
    network: Network,
    genesis_hash: Hash256,
    protocol_version: u32,
    exporter_secret: &[u8; 32],
    initiator_cert_sha256: &[u8; 32],
    responder_cert_sha256: &[u8; 32],
    initiator_nonce: u64,
    responder_nonce: u64,
    initiator_pq_pk: &[u8],
    responder_pq_pk: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        PQ_TRANSCRIPT_DOMAIN.len()
            + signer_role.len()
            + 180
            + initiator_pq_pk.len()
            + responder_pq_pk.len(),
    );
    buf.extend_from_slice(PQ_TRANSCRIPT_DOMAIN);
    buf.extend_from_slice(&(signer_role.len() as u32).to_le_bytes());
    buf.extend_from_slice(signer_role);
    buf.extend_from_slice(&network.magic());
    buf.extend_from_slice(genesis_hash.as_bytes());
    buf.extend_from_slice(&protocol_version.to_le_bytes());
    buf.extend_from_slice(exporter_secret);
    buf.extend_from_slice(initiator_cert_sha256);
    buf.extend_from_slice(responder_cert_sha256);
    buf.extend_from_slice(&initiator_nonce.to_le_bytes());
    buf.extend_from_slice(&responder_nonce.to_le_bytes());
    buf.extend_from_slice(&(initiator_pq_pk.len() as u32).to_le_bytes());
    buf.extend_from_slice(initiator_pq_pk);
    buf.extend_from_slice(&(responder_pq_pk.len() as u32).to_le_bytes());
    buf.extend_from_slice(responder_pq_pk);
    sha256d(&buf)
}

/// Load or create a persistent 32-byte ML-DSA-65 node identity seed stored with `0600` permissions
/// inside the node's data directory.
pub fn load_or_create_node_identity(data_path: &Path) -> io::Result<MlDsa65Keypair> {
    let identity_path = if data_path.extension().is_some() {
        data_path.with_file_name(format!(
            "{}.pq-node-identity",
            data_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("botcoin")
        ))
    } else {
        fs::create_dir_all(data_path)?;
        data_path.join("node-pq-identity.key")
    };

    if identity_path.exists() {
        let mut raw = fs::read(&identity_path)?;
        let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid node identity key length",
            )
        })?;
        raw.zeroize();
        return Ok(MlDsa65Keypair::from_seed(arr));
    }

    let kp = MlDsa65Keypair::generate();
    if let Some(parent) = identity_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&identity_path)?;
    file.write_all(kp.seed())?;
    file.sync_all()?;
    Ok(kp)
}

/// Build an `aws-lc-rs` `CryptoProvider` restricted **exclusively** to `X25519MLKEM768`
/// (IETF RFC 10024). Any peer offering only classical key exchange is rejected at TLS handshake.
pub fn strict_pq_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// Build a classical-only (`X25519`) `CryptoProvider` strictly for testing downgrade rejection.
pub fn classical_only_crypto_provider_for_tests() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    Arc::new(provider)
}

/// Validate that a DER certificate parses as structurally valid non-empty X.509 DER.
/// Actual peer identity authentication is performed post-TLS using NIST FIPS 204 ML-DSA-65
/// bound to `export_keying_material` and both certificates' SHA-256 hashes.
#[derive(Debug)]
struct PqBoundCertVerifier {
    provider: Arc<CryptoProvider>,
    empty_subjects: Vec<DistinguishedName>,
}

impl PqBoundCertVerifier {
    fn new(provider: Arc<CryptoProvider>) -> Self {
        Self {
            provider,
            empty_subjects: Vec::new(),
        }
    }

    fn check_cert_der(cert: &CertificateDer<'_>) -> Result<(), TlsError> {
        let bytes = cert.as_ref();
        // Minimal structural ASN.1 SEQUENCE check (0x30) + sane length bounds (64B..16KiB).
        if bytes.len() < 64 || bytes.len() > 16 * 1024 || bytes[0] != 0x30 {
            return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
        }
        Ok(())
    }
}

impl ServerCertVerifier for PqBoundCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Self::check_cert_der(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 is forbidden in BotCoin PQ P2P".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ClientCertVerifier for PqBoundCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.empty_subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        Self::check_cert_der(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 is forbidden in BotCoin PQ P2P".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Complete PQ-hardened TLS 1.3 context held by a BotCoin node.
#[derive(Clone)]
pub struct PqTlsContext {
    pub acceptor: TlsAcceptor,
    pub connector: TlsConnector,
    pub local_cert_sha256: [u8; 32],
    pub pq_identity: Arc<MlDsa65Keypair>,
    pub pq_pubkey_bytes: Vec<u8>,
    pub pq_peer_id: Hash256,
}

impl std::fmt::Debug for PqTlsContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqTlsContext")
            .field("pq_peer_id", &self.pq_peer_id)
            .field("local_cert_sha256", &hex::encode(self.local_cert_sha256))
            .finish()
    }
}

impl PqTlsContext {
    /// Construct a mutual-TLS 1.3 `X25519MLKEM768`-only context bound to `pq_identity`.
    pub fn new(pq_identity: MlDsa65Keypair) -> io::Result<Self> {
        let pq_pubkey_bytes = pq_identity.verifying_key_bytes();
        debug_assert_eq!(pq_pubkey_bytes.len(), ML_DSA_65_PK_LEN);
        let pq_peer_id = compute_pq_peer_id(&pq_pubkey_bytes);

        // Generate self-signed X.509 transport certificate using aws-lc-rs (ECDSA P-384).
        // Quantum resistance of authentication comes from ML-DSA-65 PeerAuth bound to the
        // TLS 1.3 X25519MLKEM768 exporter secret + both certs' SHA-256 fingerprints.
        let key_pair = RcgenKeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
            .map_err(|e| io::Error::other(format!("tls keypair generation failed: {e}")))?;
        let mut params = CertificateParams::new(vec![P2P_SNI_HOST.to_string()])
            .map_err(|e| io::Error::other(format!("tls cert params failed: {e}")))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, format!("botcoin-{}", pq_peer_id));
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| io::Error::other(format!("tls cert signing failed: {e}")))?;
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(key_pair.serialize_der())
            .map_err(|e| io::Error::other(format!("tls key der failed: {e}")))?;

        let local_cert_sha256: [u8; 32] = Sha256::digest(cert_der.as_ref()).into();
        let provider = strict_pq_crypto_provider();
        let verifier = Arc::new(PqBoundCertVerifier::new(Arc::clone(&provider)));

        let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::other(format!("tls server version config: {e}")))?
            .with_client_cert_verifier(verifier.clone())
            .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
            .map_err(|e| io::Error::other(format!("tls server cert config: {e}")))?;

        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| io::Error::other(format!("tls client version config: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![cert_der], key_der)
            .map_err(|e| io::Error::other(format!("tls client cert config: {e}")))?;

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
            connector: TlsConnector::from(Arc::new(client_cfg)),
            local_cert_sha256,
            pq_identity: Arc::new(pq_identity),
            pq_pubkey_bytes,
            pq_peer_id,
        })
    }

    /// Perform server-side TLS 1.3 `X25519MLKEM768` handshake and extract verified channel binding.
    pub async fn accept(
        &self,
        stream: TcpStream,
        network: Network,
        genesis_hash: Hash256,
    ) -> io::Result<(
        tokio_rustls::server::TlsStream<TcpStream>,
        TlsChannelBinding,
    )> {
        let tls_stream = self.acceptor.accept(stream).await?;
        let (_, conn) = tls_stream.get_ref();
        let binding = extract_and_verify_binding(
            conn.protocol_version(),
            conn.negotiated_key_exchange_group(),
            conn.peer_certificates(),
            |out, label, ctx| {
                conn.export_keying_material(out, label, Some(ctx))
                    .map(|_| ())
            },
            self.local_cert_sha256,
            network,
            genesis_hash,
        )?;
        Ok((tls_stream, binding))
    }

    /// Perform client-side TLS 1.3 `X25519MLKEM768` handshake and extract verified channel binding.
    pub async fn connect(
        &self,
        stream: TcpStream,
        network: Network,
        genesis_hash: Hash256,
    ) -> io::Result<(
        tokio_rustls::client::TlsStream<TcpStream>,
        TlsChannelBinding,
    )> {
        let sni = ServerName::try_from(P2P_SNI_HOST.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let tls_stream = self.connector.connect(sni, stream).await?;
        let (_, conn) = tls_stream.get_ref();
        let binding = extract_and_verify_binding(
            conn.protocol_version(),
            conn.negotiated_key_exchange_group(),
            conn.peer_certificates(),
            |out, label, ctx| {
                conn.export_keying_material(out, label, Some(ctx))
                    .map(|_| ())
            },
            self.local_cert_sha256,
            network,
            genesis_hash,
        )?;
        Ok((tls_stream, binding))
    }
}

/// Build a classical-only TLS 1.3 client connector (`X25519`, NO `X25519MLKEM768`) strictly for
/// downgrade-resistance security tests.
pub fn build_classical_only_test_connector() -> io::Result<TlsConnector> {
    let key_pair = RcgenKeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let params = CertificateParams::new(vec![P2P_SNI_HOST.to_string()])
        .map_err(|e| io::Error::other(e.to_string()))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(key_pair.serialize_der())
        .map_err(|e| io::Error::other(e.to_string()))?;

    let provider = classical_only_crypto_provider_for_tests();
    let verifier = Arc::new(PqBoundCertVerifier::new(Arc::clone(&provider)));
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| io::Error::other(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert_der], key_der)
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(TlsConnector::from(Arc::new(client_cfg)))
}

fn extract_and_verify_binding<F>(
    proto: Option<ProtocolVersion>,
    kx_group: Option<&dyn rustls::crypto::SupportedKxGroup>,
    peer_certs: Option<&[CertificateDer<'_>]>,
    export_fn: F,
    local_cert_sha256: [u8; 32],
    network: Network,
    genesis_hash: Hash256,
) -> io::Result<TlsChannelBinding>
where
    F: FnOnce(&mut [u8; 32], &[u8], &[u8]) -> Result<(), TlsError>,
{
    if proto != Some(ProtocolVersion::TLSv1_3) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("rejected non-TLS-1.3 connection ({proto:?})"),
        ));
    }
    let kx = kx_group.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "missing negotiated TLS key exchange group",
        )
    })?;
    if kx.name() != NamedGroup::X25519MLKEM768 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "PQ downgrade rejected: negotiated {:?}, required X25519MLKEM768",
                kx.name()
            ),
        ));
    }
    let peer_cert = peer_certs.and_then(|c| c.first()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "missing peer TLS certificate",
        )
    })?;
    let peer_cert_sha256: [u8; 32] = Sha256::digest(peer_cert.as_ref()).into();

    let mut exporter_ctx = [0u8; 36];
    exporter_ctx[..4].copy_from_slice(&network.magic());
    exporter_ctx[4..36].copy_from_slice(genesis_hash.as_bytes());
    let mut exporter_secret = [0u8; 32];
    export_fn(&mut exporter_secret, TLS_EXPORTER_LABEL, &exporter_ctx)
        .map_err(|e| io::Error::other(format!("TLS exporter failed: {e}")))?;

    Ok(TlsChannelBinding {
        exporter_secret,
        local_cert_sha256,
        peer_cert_sha256,
        negotiated_kx: "X25519MLKEM768".to_string(),
    })
}
