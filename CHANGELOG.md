# Changelog

All notable changes to BotCoin are documented in this file.

## [0.3.0] - 2026-12-26

### Added
- **Post-Quantum Cryptography (NIST Standards)**:
  - NIST FIPS 204 **ML-DSA-65** (`ml-dsa 0.1.3`) for v2 transactions, Bech32m v2 256-bit address commitments, and P2P peer authentication.
  - NIST FIPS 203 **ML-KEM-768** (`ml-kem 0.3.8`) and **TLS 1.3 `X25519MLKEM768`** (IETF RFC 10024 via `rustls 0.23.49` + `aws-lc-rs 1.20.0`) with RFC 8446 `export_keying_material` channel binding.
  - Official NIST ACVP Known-Answer Tests covering ML-DSA-65 (KeyGen, SigGen, SigVer valid/invalid) and ML-KEM-768 (KeyGen, Encap, Decap).
- **BotCoin PQ Wallet v2**: Default `ML-DSA-65` wallet (`version: 3`), isolated mnemonic derivation domains, `wallet migrate-utxos` for sweeping legacy Ed25519 UTXOs, KDF iteration bounds (`100k..=5M`), metadata integrity verification, and memory zeroization.
- **Versioned Consensus Activation**: Network-specific `pq_activation_height` and `legacy_output_sunset_height` preserving genesis blocks and historical v1 transactions bit-for-bit.
- **Cross-Device LAN/WAN & Android ARM64 Support**:
  - Self-dial prevention on LAN/WAN IPs, IPv6 `SocketAddr` formatting, DNS/DDNS `--connect` tracking, `--external-addr` flag, `botcoin-node peers` CLI subcommand, deterministic `utxo_set_hash` in RPC/CLI status, and Unix `SIGTERM` graceful shutdown.
  - Native Android ARM64 (`aarch64-linux-android`, API 24+, 16 KB page-aligned) build pipeline and Termux installation guide.
- **Security Testing & Multi-Platform CI/CD**:
  - 9 `cargo-fuzz` libFuzzer + ASAN targets (`pq_signature`, `wallet_parser`, `p2p_parser`, `tx_deser`, `block_deser`, `address_decode`, `compact_target`, `merkle_tree`, `wallet_recovery`).
  - 3-node adversarial P2P & cross-device LAN test suites.
  - Multi-platform GitHub Actions release workflow (Linux x86_64/ARM64, Android ARM64, Windows x86_64/ARM64, macOS Intel/Apple Silicon, experimental FreeBSD x86_64).

### Security
- Upgraded `ed25519-dalek` to `3.0.0` (`curve25519-dalek 5.1.0`), resolving `RUSTSEC-2026-0620`.
- Added application-layer `PeerAuth` replay cache (`seen_auth_transcripts`) and canonical lowercase hex/Bech32m consensus enforcement.

## [0.2.0] - 2026-12-25

### Added
- Migrated blockchain storage from JSON to ACID embedded `redb` database with fast startup, `BlockUndo` reorg support, and safe JSON-to-`redb` migration with fsynced backup & replay verification.
- Hardened P2P networking (per-IP/directional caps, rate limiting, misbehavior scoring & IP banning, loopback-enforced HTTP RPC, live monitoring metrics).
- Added BIP-94 timewarp protection, locktime enforcement, CVE-2012-2459 / CVE-2018-17144 defenses, and initial `cargo-fuzz` + `proptest` suites.

## [0.1.0] - 2026-12-24

### Added
- Initial Rust workspace (`botcoin-core` and `botcoin-node`) with independent genesis blocks, SHA-256d Proof of Work, UTXO model, Ed25519 transactions, Bech32m addresses, local encrypted wallet, multi-threaded CPU mining, mempool, and TCP P2P sync.
