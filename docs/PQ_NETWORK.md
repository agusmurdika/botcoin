# BotCoin Post-Quantum P2P Network Protocol

## 1. Two-Layer Post-Quantum Transport Architecture

Key exchange confidentiality and peer identity authentication are strictly separated:

1. **Layer 1 — Hybrid Post-Quantum TLS 1.3 Key Exchange (`X25519MLKEM768`, IETF RFC 10024)**:
   - Implemented using `rustls 0.23.49` + `tokio-rustls 0.26.6` + `aws-lc-rs 1.20.0` (no `ring` provider, TLS 1.2 disabled at compile time and runtime).
   - In default `P2pSecurityMode::PqStrict`, the `CryptoProvider`'s `kx_groups` list is restricted **exclusively** to `aws_lc_rs::kx_group::X25519MLKEM768`.
   - After TLS handshake completion, both sides assert `protocol_version == TLSv1_3` and `negotiated_key_exchange_group == NamedGroup::X25519MLKEM768`.
   - Protects all P2P traffic against classical eavesdropping and quantum **Harvest Now, Decrypt Later (HNDL)** attacks.

2. **Layer 2 — Mutual Post-Quantum Peer Identity Authentication (NIST FIPS 204 ML-DSA-65)**:
   - Every node generates and persists a 32-byte ML-DSA-65 identity seed (`<data_dir>/node-pq-identity.key`, Unix `0600`) with deterministic 256-bit `pq_peer_id = SHA256d("BotCoin-PeerId-v1" || pk_1952)`.
   - Both peers present mutual TLS 1.3 X.509 certificates and extract a 32-byte RFC 8446 §7.5 `export_keying_material` secret (`label = "EXPORTER-BotCoin-PQ-P2P-v1"`, `context = network.magic() || genesis_hash`) cryptographically bound to the exact `X25519MLKEM768` TLS 1.3 handshake transcript.
   - Immediately after exchanging `Version` messages (carrying `pq_pubkey_hex` and `pq_peer_id`), both peers compute role-separated transcripts (`"initiator"` vs. `"responder"`):
     ```text
     SHA256d("BotCoin-PQ-P2P-Transcript-v1"
       || role || network.magic() || genesis_hash || protocol_version
       || tls_exporter_secret || initiator_cert_sha256 || responder_cert_sha256
       || initiator_nonce || responder_nonce
       || initiator_pq_pk || responder_pq_pk)
     ```
   - Both peers exchange `NetMessage::PeerAuth { signature_hex }` signed with ML-DSA-65 (FIPS 204 context `"BotCoin-PQ-P2P-Auth-v1" || network.magic()`) and strictly verify the remote peer's signature before accepting `VerAck`.

## 2. Attack Defenses

| Threat | Defense |
| :--- | :--- |
| **Classical / TLS 1.2 Downgrade** | Exclusive `X25519MLKEM768` `kx_groups`, TLS 1.2 compiled out & rejected, post-handshake `NamedGroup` assertion. Verified by automated downgrade test. |
| **MITM (Classical or Quantum)** | Even if a quantum attacker forged a classical ECDSA TLS certificate, the two sides' `tls_exporter_secret` and cert hashes would diverge and the attacker cannot forge either peer's ML-DSA-65 `PeerAuth` signature. |
| **Replay & Reflection Attacks** | Fresh `X25519MLKEM768` `tls_exporter_secret`, fresh 64-bit nonces from both peers, and distinct `"initiator"` / `"responder"` role tags prevent replaying or reflecting prior `PeerAuth` signatures. |
| **Peer Impersonation** | `pq_peer_id` is cryptographically bound to the 1,952-byte ML-DSA-65 public key verified in `PeerAuth`. |
| **Invalid Certificates** | Custom `ServerCertVerifier` / `ClientCertVerifier` reject malformed DER and verify real TLS 1.3 `CertificateVerify` signatures via `aws-lc-rs`. |

## 3. Explicit Test-Only Fallback Policy

- Default mode is **always** `P2pSecurityMode::PqStrict`.
- A `PqStrict` node **never** silently downgrades to plaintext or classical TLS.
- `--allow-insecure-plaintext-p2p` is permitted **only** on `testnet` and `regtest` for controlled debugging and is **hard-rejected on `mainnet`**.
