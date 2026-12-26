# BotCoin

[![CI Security Gate](https://github.com/agusmurdika/botcoin/actions/workflows/security.yml/badge.svg)](https://github.com/agusmurdika/botcoin/actions/workflows/security.yml)
[![Release Builds](https://github.com/agusmurdika/botcoin/actions/workflows/release.yml/badge.svg)](https://github.com/agusmurdika/botcoin/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-black.svg)](Cargo.toml)
[![Post-Quantum](https://img.shields.io/badge/PQ-ML--DSA--65%20%7C%20X25519MLKEM768-0f766e.svg)](docs/POST_QUANTUM_SECURITY.md)

**BotCoin** is an independent, Post-Quantum-Ready Proof-of-Work UTXO blockchain and full node written in Rust (`botcoin-core` and `botcoin-node`). Architected with [Bitcoin Core](https://github.com/bitcoin/bitcoin) (MIT) as a technical reference, BotCoin maintains its own genesis blocks, network parameters, consensus rules, Bech32m v1/v2 address formats, embedded ACID `redb` storage, NIST-standardized Post-Quantum signatures (**ML-DSA-65 / FIPS 204**), and mandatory hybrid Post-Quantum P2P transport security (**TLS 1.3 `X25519MLKEM768` / RFC 10024** bound to mutual **ML-DSA-65** peer authentication).

> **Status & Security Notice:** BotCoin (`v0.3.0`) is a **testnet-ready** engineering implementation. It has **not** undergone an independent third-party cryptographic or protocol audit. Do **not** deploy to a value-bearing mainnet or use it to secure real funds.

---

## Table of Contents

- [Project Overview](#project-overview)
- [Core Features](#core-features)
- [Blockchain Architecture](#blockchain-architecture)
- [Proof of Work](#proof-of-work)
- [Consensus Mechanism](#consensus-mechanism)
- [Post-Quantum Cryptography](#post-quantum-cryptography)
  - [ML-DSA-65 (NIST FIPS 204)](#ml-dsa-65-nist-fips-204)
  - [ML-KEM-768 (NIST FIPS 203)](#ml-kem-768-nist-fips-203)
  - [Hybrid TLS 1.3 (`X25519MLKEM768`)](#hybrid-tls-13-x25519mlkem768)
- [Wallet Architecture](#wallet-architecture)
- [P2P Networking](#p2p-networking)
- [Security Model](#security-model)
- [Installation Guide](#installation-guide)
- [Build from Source](#build-from-source)
- [CLI Reference](#cli-reference)
- [Running a Node](#running-a-node)
- [Wallet Usage](#wallet-usage)
- [Network Configuration](#network-configuration)
- [Roadmap](#roadmap)
- [Contribution Guidelines](#contribution-guidelines)
- [License](#license)
- [Security Disclosure](#security-disclosure)
- [Current Limitations](#current-limitations)

---

## Project Overview

BotCoin is built from scratch in Rust as a two-crate workspace:

- **`botcoin-core`**: Consensus rules, SHA-256d Proof of Work, difficulty retargeting, UTXO model, Merkle tree validation, versioned v1/v2 transactions, NIST FIPS 204 ML-DSA-65 & FIPS 203 ML-KEM-768 wrappers, Bech32m v1/v2 addresses, ACID `redb` persistence and JSON-to-`redb` migration, mempool policy, CPU miner, and local deterministic PQ Wallet v2.
- **`botcoin-node`**: Full-node executable implementing TLS 1.3 `X25519MLKEM768` + `ML-DSA-65` mutual peer authentication, binary-framed P2P protocol, headers-first synchronization, peer discovery, misbehavior scoring & IP banning, loopback-enforced HTTP JSON RPC, and CLI wallet/mining tools.

---

## Core Features

- **Post-Quantum Digital Signatures (Default)**: NIST FIPS 204 **ML-DSA-65** (`ml-dsa 0.1.3`) for v2 transactions, Bech32m v2 256-bit address commitments, and P2P peer identity authentication.
- **Post-Quantum Encrypted P2P Transport (Default)**: Mandatory **TLS 1.3** (`rustls` + `aws-lc-rs`, zero TLS 1.2, zero `ring`) restricted exclusively to **IETF RFC 10024 `X25519MLKEM768`** hybrid key exchange, channel-bound via RFC 8446 `export_keying_material` to mutual **ML-DSA-65** signatures.
- **Versioned Consensus & Safe Migration**: Preserves historical v1 Ed25519 transactions and genesis hashes bit-for-bit, activates PQ v2 transactions at network-specific activation heights, sunsets new legacy Ed25519 outputs after the sunset height, and provides local `wallet migrate-utxos` sweeping.
- **ACID Embedded Blockchain Storage (`redb`)**: Copy-on-write transactional database storing blocks, block index (hash & height), ordered chainwork index, active UTXO set, `BlockUndo` records, invalid block cache, and network metadata for fast startup without full genesis replay.
- **Multi-Threaded SHA-256d CPU Miner**: Built-in real Proof-of-Work miner with mempool fee-rate selection and automatic tip-change cancellation.
- **Hardened Local-Only Wallet & RPC**: Encrypted local wallets (`PBKDF2-HMAC-SHA256` + `ChaCha20-Poly1305`, `0600` permissions, memory zeroization), strictly local signing, and HTTP RPC locked to `127.0.0.1` by default.

---

## Blockchain Architecture

```mermaid
flowchart TD
    subgraph Client["Local User Space (Keys Stay Local)"]
        CLI["botcoin-node CLI"]
        Wallet["PQ Wallet v2\nML-DSA-65 + ChaCha20-Poly1305"]
        CLI --> Wallet
    end

    subgraph Node["botcoin-node Full Node"]
        RPC["HTTP JSON RPC\n127.0.0.1 Only"]
        P2P["P2P Engine\nTLS 1.3 X25519MLKEM768\n+ ML-DSA-65 PeerAuth"]
        Mempool["Bounded Mempool\n64 MiB / 10k tx / Ancestor-Safe"]
        Miner["SHA-256d CPU Miner"]
        Core["botcoin-core Consensus Engine\nPoW · Retarget · UTXO · Reorg · PQ v2"]
        DB[("redb ACID Database\nchain.redb")]
        ID[("Node PQ Identity\nnode-pq-identity.key")]

        RPC --> Core
        RPC --> Mempool
        RPC --> Miner
        P2P --> ID
        P2P --> Core
        P2P --> Mempool
        Miner --> Core
        Miner --> Mempool
        Core --> DB
    end

    Peers(("Remote BotCoin Peers\nLAN / WAN / Termux"))

    CLI -- "Local HTTP 127.0.0.1\n(Signed Tx Only)" --> RPC
    P2P <== "Encrypted PQ TLS 1.3\n24B Framed Protocol" ==> Peers
```

---

## Proof of Work

- **Hash Function**: Double SHA-256 (`SHA256(SHA256(header))`) over an 88-byte canonical block header (`version`, `prev_block`, `merkle_root`, `timestamp`, `bits`, `nonce`). Full 256-bit hashes are preserved without truncation.
- **Difficulty Retargeting**: Target block interval `120s` (2 minutes), retarget epoch `720` blocks (~24 hours), 320-bit overflow-free retarget arithmetic clamped to `[1/4x, 4x]`, with BIP-94-inspired timewarp protection (`MAX_TIMEWARP_SECS = 600`) across retarget boundaries.
- **Quantum Analysis**: Under Grover's algorithm, a fault-tolerant quantum computer offers a theoretical quadratic speedup on unstructured preimage search (reducing 256-bit preimage resistance to ~128-bit effective security), constrained in practice by serial circuit depth and error-correction overhead. BotCoin does **not** claim SHA-256d is immune to quantum speedups; see [docs/QUANTUM_THREAT_MODEL.md](docs/QUANTUM_THREAT_MODEL.md).

---

## Consensus Mechanism

- **UTXO Accounting**: Strictly tracks unspent outputs by `(txid, vout)` in `UtxoSet` with `BlockUndo` records for atomic chain reorganizations.
- **Monetary Schedule**: Initial block subsidy `25 BOT` (`1 BOT = 100,000,000` base units), halving every `420,000` blocks, hard cap `21,000,000 BOT`.
- **Block & Transaction Limits**:
  - `MAX_BLOCK_SIZE = 2,000,000` canonical bytes (2 MiB)
  - `MAX_TX_SIZE = 100,000` canonical bytes
  - `MAX_BLOCK_TXS = 5,000`
  - `MAX_BLOCK_PQ_SIGOPS = 500` (bounds worst-case ML-DSA-65 verification CPU time per block)
  - `DUST_LIMIT = 546` base units
- **Security Checks**: Cumulative chainwork fork choice, CVE-2012-2459 Merkle tree mutation rejection, CVE-2018-17144 duplicate input rejection, CVE-2010-5139 overflow checks, coinbase height commitment (BIP-34 style), coinbase maturity enforcement, locktime finality, canonical lowercase hex and Bech32m enforcement, and invalid fork subtree pruning.
- **Versioned Activation**:
  - Transaction `version = 1` (legacy Ed25519) remains valid for historical replay and genesis preservation.
  - Transaction `version = 2` (`TX_VERSION_PQ`) enables ML-DSA-65 inputs and v2 PQ address outputs at `pq_activation_height`.
  - After `legacy_output_sunset_height`, creating **new** outputs to legacy Ed25519 addresses is rejected by consensus while existing legacy UTXOs remain spendable for migration into PQ addresses.

---

## Post-Quantum Cryptography

All Post-Quantum primitives rely on actively maintained standard libraries — zero custom cryptographic math is implemented in BotCoin.

### ML-DSA-65 (NIST FIPS 204)

- **Library**: `ml-dsa 0.1.3` (RustCrypto, `zeroize` enabled).
- **Sizes**: 32-byte seed, `1,952`-byte public key, `3,309`-byte deterministic signature.
- **Domain Separation**:
  - Transaction v2 signing context: `"BotCoin-MLDSA65-Tx-v2" || network.magic()` (25 bytes).
  - P2P peer authentication context: `"BotCoin-PQ-P2P-Auth-v1" || network.magic()` (26 bytes).
- **Verified Official NIST ACVP KATs**: KeyGen (`tcId: 26`), deterministic external SigGen (`tcId: 32`), and SigVer valid (`tcId: 32`) + invalid (`tcId: 31`) verified in `cargo test`.

### ML-KEM-768 (NIST FIPS 203)

- **Library**: `ml-kem 0.3.8` (RustCrypto, `getrandom` + `zeroize` enabled) and `aws-lc-rs 1.20.0` (for TLS 1.3 `X25519MLKEM768`).
- **Sizes**: 64-byte `(d || z)` seed, `1,184`-byte encapsulation key, `1,088`-byte ciphertext, `32`-byte shared secret.
- **Verified Official NIST ACVP KATs**: KeyGen (`tcId: 26`), Encapsulation (`tcId: 26`), and Decapsulation (`tcId: 86`) verified in `cargo test`.

### Hybrid TLS 1.3 (`X25519MLKEM768`)

- **Library**: `rustls 0.23.49` + `tokio-rustls 0.26.6` + `aws-lc-rs 1.20.0` (no `tls12`, no `ring`).
- **Strict Policy (`PqStrict` default)**: `kx_groups` is restricted exclusively to `X25519MLKEM768` (IETF RFC 10024). Classical-only (`X25519`) and plaintext peers are rejected at handshake with no silent downgrade.
- **Mutual PQ Peer Authentication**: After TLS 1.3 completes, both peers extract a 32-byte RFC 8446 §7.5 `export_keying_material` secret bound to network magic and genesis hash, compute a role-separated transcript binding both mutual TLS cert SHA-256 fingerprints, nonces, and ML-DSA-65 public keys, and exchange ML-DSA-65 `PeerAuth` signatures protected by an application-layer replay cache (`seen_auth_transcripts`).

---

## Wallet Architecture

- **BotCoin PQ Wallet v2 (`version: 3`, default)**: Generates 256-bit entropy via `OsRng`, derives a 24-word BIP-39 mnemonic, and derives deterministic child seeds via `HMAC-SHA512` using domain `"BotCoin-HD-MLDSA65-v2" || network.magic() || index`.
- **Legacy Domain Isolation**: Legacy Ed25519 wallets use `"BotCoin-HD-Ed25519-v1"`. Recovering a legacy mnemonic as PQ Wallet v2 will never silently collide with legacy addresses; legacy wallets must be explicitly recovered with `--legacy-ed25519` and migrated via `wallet migrate-utxos`.
- **Address Format (Bech32m)**:
  - **v2 PQ (default)**: 34-byte payload `[0x02 || alg_id=0x02 || SHA256d("BotCoin-Addr-v2" || magic || alg || pk)]` (full 256-bit commitment).
  - **v1 Legacy (deprecated)**: 21-byte payload `[0x01 || SHA256d("BotCoin-Addr-v1" || pk)[0..20]]` (160-bit Ed25519 hash, explicitly flagged as quantum-vulnerable).
- **At-Rest Encryption**: `PBKDF2-HMAC-SHA256` (`150,000` iterations, enforced `100,000..=5,000,000` on load) + `ChaCha20-Poly1305` AEAD with fresh random salt & nonce per save, atomic write with Unix `0600` permissions, `primary_address` / version / algorithm integrity verification on load, and `ZeroizeOnDrop`.

---

## P2P Networking

- **Framing**: 24-byte binary header (`magic[4] | command[12] | length[4] | sha256d_checksum[4]`) + bounded payload (`MAX_P2P_PAYLOAD_SIZE = 6 MiB`), transported inside TLS 1.3 `X25519MLKEM768`.
- **Protocol**: `Version`, `PeerAuth`, `VerAck`, `Ping`/`Pong`, `GetAddr`/`Addr`, `GetHeaders`/`Headers`, `Inv`/`GetData`/`NotFound`, `Block`, `Tx`, `Mempool`.
- **LAN & WAN Support**: Default P2P listener binds `0.0.0.0:<port>`, supports IPv4, IPv6, and DNS/DDNS `--connect` peers, supports `--external-addr` for port-forwarded WAN hosts, prevents self-dials, and filters loopback addresses from remote `GetAddr` responses.
- **DoS Protections**: Global (`64`), inbound (`48`), outbound (`16`), and per-IP (`3` public / `16` loopback) connection limits; bounded per-peer `known_inv` (`10,000`); dual sliding-window frame/byte rate limits (`400 frames` / `32 MiB` per 10s); misbehavior scoring (`100` → 15-minute IP ban); handshake failure tracking.

---

## Security Model

- **Automated Verification**:
  - `38/38` workspace unit, consensus, NIST ACVP KAT, property, storage/crash-recovery, PQ TLS downgrade/MITM/replay, 3-node adversarial, and cross-device LAN integration tests.
  - `9` `cargo-fuzz` (libFuzzer + AddressSanitizer) targets (`address_decode`, `tx_deser`, `block_deser`, `p2p_parser`, `compact_target`, `merkle_tree`, `wallet_recovery`, `pq_signature`, `wallet_parser`) — 1.62M+ executions with 0 crashes/OOM.
  - `cargo audit` (0 advisories) and `cargo deny check` (advisories, bans, licenses, sources).
- **Detailed Security Documentation**:
  - [SECURITY.md](SECURITY.md) — Vulnerability disclosure policy
  - [docs/POST_QUANTUM_SECURITY.md](docs/POST_QUANTUM_SECURITY.md) — Cryptographic inventory & NIST mapping
  - [docs/QUANTUM_THREAT_MODEL.md](docs/QUANTUM_THREAT_MODEL.md) — Quantum attacker model & residual risks
  - [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — Classical consensus & P2P threat model
  - [docs/SECURITY.md](docs/SECURITY.md) — Node hardening & RPC safety

---

## Installation Guide

End users do **not** need to install Rust, Cargo, C compilers, or the Android NDK. Download the precompiled binary for your operating system and architecture from the [GitHub Releases](https://github.com/agusmurdika/botcoin/releases) page and verify its checksum against `SHA256SUMS`.

### Platform Matrix

| Platform | Architecture | Format | Distribution Status |
|---|---|---|---|
| **Linux** | `x86_64` | `.tar.gz`, `.deb` | Locally built & verified + CI Release |
| **Linux** | `aarch64` (ARM64) | `.tar.gz`, `.deb` | CI Release (`ubuntu-22.04-arm`) |
| **Android (Termux)** | `aarch64` (ARM64, API 24+) | Native ELF binary / `.tar.gz` | Locally built & verified (`readelf`) + CI Release |
| **Windows** | `x86_64` | `.zip` | CI Release (`windows-latest`) |
| **Windows** | `aarch64` (ARM64) | `.zip` | CI Release (`windows-latest` MSVC ARM64) |
| **macOS** | `aarch64` (Apple Silicon) | `.tar.gz`, `.dmg` | CI Release (`macos-latest`) |
| **macOS** | `x86_64` (Intel) | `.tar.gz`, `.dmg` | CI Release (`macos-latest` cross-target) |
| **FreeBSD** | `x86_64` | `.tar.gz` | Experimental CI Release (best-effort) |

### Linux (`x86_64` / `aarch64`)
```bash
# Download release tarball & SHA256SUMS from GitHub Releases, then:
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf botcoin-v0.3.0-x86_64-unknown-linux-gnu.tar.gz
install -Dm755 botcoin-node ~/.local/bin/botcoin-node
botcoin-node --version
```

### Android ARM64 (Termux)
No Rust or compiler required on your phone. Follow [dist/android-aarch64/INSTALL-TERMUX.md](dist/android-aarch64/INSTALL-TERMUX.md):
```bash
# Inside Termux ($HOME, NOT /sdcard):
sha256sum -c --ignore-missing SHA256SUMS
chmod 0755 botcoin-node
mv botcoin-node "$HOME/.local/bin/botcoin-node"
botcoin-node --version
```

### Windows (`x86_64` / `aarch64`)
Extract `botcoin-v0.3.0-x86_64-pc-windows-msvc.zip` (verify with `Get-FileHash botcoin-v0.3.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256`) and run `botcoin-node.exe --version` from PowerShell.

### macOS (Apple Silicon / Intel)
Verify `shasum -a 256 -c --ignore-missing SHA256SUMS`, extract the `.tar.gz` (or mount the `.dmg`), copy `botcoin-node` to `/usr/local/bin` or `~/.local/bin`, and run `botcoin-node --version`.

---

## Build from Source

### Prerequisites
- Rust stable toolchain (`1.85+`, install via [rustup.rs](https://rustup.rs))
- C/C++ compiler, `cmake`, and `perl` (for `aws-lc-sys`):
  - **Fedora / RHEL**: `sudo dnf install -y git gcc gcc-c++ cmake perl make pkgconf-pkg-config`
  - **Ubuntu / Debian**: `sudo apt install -y git build-essential cmake perl pkg-config`
  - **Arch Linux**: `sudo pacman -S --needed git base-devel cmake perl pkgconf`
  - **macOS**: `xcode-select --install && brew install cmake`

### Build & Test
```bash
git clone https://github.com/agusmurdika/botcoin.git
cd botcoin
cargo build --release --bin botcoin-node
cargo test --workspace
```

### Cross-Compile for Android ARM64 (Termux)
Requires `rustup target add aarch64-linux-android` and Android NDK r27c+:
```bash
export ANDROID_NDK_ROOT="$HOME/Android/Sdk/ndk/android-ndk-r27c"
./scripts/build_android_aarch64.sh
```

---

## CLI Reference

Global option: `--network <mainnet|testnet|regtest>` (default: `testnet`).

| Command | Description |
|---|---|
| `botcoin-node start` | Start full node (`--p2p`, `--rpc`, `--data`, `--connect`, `--external-addr`, `--mine-address`, `--mine-threads`) |
| `botcoin-node status` | Display live status via `--rpc` or offline DB via `--data` (height, tip, chainwork, difficulty, hashrate, UTXO count & `utxo_set_hash`, peers, PQ mode) |
| `botcoin-node peers` | List connected P2P peers with negotiated TLS KX group (`X25519MLKEM768`) and `pq_peer_id` |
| `botcoin-node mine` | Mine SHA-256d blocks (`--blocks`, `--threads`, `--wallet` or `--address`, `--rpc` or `--data`) |
| `botcoin-node verify-chain` | Full cryptographic genesis-to-tip consensus replay check on a `redb` database |
| `botcoin-node migrate` | Safely migrate a legacy JSON blockchain file to ACID `redb` with automatic backup & replay verification |
| `botcoin-node wallet create` | Generate an encrypted PQ Wallet v2 (`ML-DSA-65` default; `--legacy-ed25519` for testing only) |
| `botcoin-node wallet recover` | Recover a wallet from its 24-word mnemonic (`--phrase`, `--output`, `--passphrase`) |
| `botcoin-node wallet address` | Print Bech32m address at `--index` (default `0`) |
| `botcoin-node wallet balance` | Query spendable and immature BOT balance (`--rpc` or `--data`) |
| `botcoin-node wallet send` | Sign a transaction locally and broadcast via `--rpc` (`--to`, `--amount`, `--fee-per-byte`) |
| `botcoin-node wallet backup` | Export the 24-word recovery phrase from an existing local wallet |
| `botcoin-node wallet migrate-utxos` | Sweep all mature UTXOs from a legacy Ed25519 wallet into a PQ ML-DSA-65 v2 address |

---

## Running a Node

### Single Testnet Node (LAN-ready P2P, Localhost-only RPC)
```bash
botcoin-node --network testnet start \
  --p2p 0.0.0.0:29333 \
  --rpc 127.0.0.1:29332 \
  --data "$HOME/.botcoin-testnet/node1"
```

### Connecting Additional Nodes via `--connect` (LAN / WAN / Termux)
```bash
botcoin-node --network testnet start \
  --p2p 0.0.0.0:29333 \
  --rpc 127.0.0.1:29332 \
  --data "$HOME/.botcoin-testnet/node2" \
  --connect <SEED_IP_OR_HOST>:29333
```

For full 3-computer LAN, WAN port-forwarding, firewall, and recovery walkthroughs, see [docs/CROSS_DEVICE_TESTNET.md](docs/CROSS_DEVICE_TESTNET.md) and [docs/TESTNET.md](docs/TESTNET.md).

---

## Wallet Usage

```bash
# 1. Create an encrypted PQ Wallet v2 (ML-DSA-65)
botcoin-node --network testnet wallet create \
  --output "$HOME/.botcoin-testnet/alice.json" \
  --passphrase "strong-passphrase"

# 2. Display your Bech32m v2 address (tbot1...)
botcoin-node --network testnet wallet address \
  --wallet "$HOME/.botcoin-testnet/alice.json" \
  --passphrase "strong-passphrase"

# 3. Mine 11 blocks on your local testnet node (coinbase maturity = 10)
botcoin-node --network testnet mine \
  --rpc http://127.0.0.1:29332 \
  --wallet "$HOME/.botcoin-testnet/alice.json" \
  --passphrase "strong-passphrase" \
  --blocks 11 --threads 2

# 4. Send 10.0 BOT (signed locally with ML-DSA-65; private keys never leave your device)
botcoin-node --network testnet wallet send \
  --wallet "$HOME/.botcoin-testnet/alice.json" \
  --passphrase "strong-passphrase" \
  --to "<RECIPIENT_tbot1_ADDRESS>" \
  --amount 10.0 \
  --rpc http://127.0.0.1:29332
```

---

## Network Configuration

| Parameter | Mainnet (Not Launched) | Testnet | Regtest |
|---|---|---|---|
| Network ID | `botcoin-mainnet` | `botcoin-testnet` | `botcoin-regtest` |
| P2P Magic | `BOTM` | `BOTT` | `BOTR` |
| Default P2P Port | `19333` | `29333` | `39333` |
| Default RPC Port (loopback) | `19332` | `29332` | `39332` |
| Bech32m HRP | `bot` (`bot1...`) | `tbot` (`tbot1...`) | `rbot` (`rbot1...`) |
| Coinbase Maturity | `100` blocks | `10` blocks | `2` blocks |
| PQ Activation Height | `10,000` | `1` | `0` |
| Legacy Output Sunset Height | `50,000` | `100` | Disabled (`None`) |
| Genesis Hash | `0000042582b0605bc77ea5fb9d4219c09195349e3b6b218513cfd53020c0b6a7` | `0009d307565ae465a2bf8fcd4c0c2e0bf6c24cf528418270ce5aa3c4c56cb001` | `23ec9b30fd13c1d000038fa3ad24deb1e330d18697b0dd29e5932af35fe6d8bf` |

---

## Roadmap

- Multi-operator public WAN testnet soak testing across Linux, Android (Termux), Windows, and macOS nodes.
- Binary wire encoding for P2P witnesses to reduce ~2x hex JSON transport overhead.
- Native X.509 ML-DSA TLS transport certificates once standardized and supported in `rustls` / `rcgen`.
- Optional Argon2id KDF upgrade for PQ Wallet v2 encryption (preserving PBKDF2 backward compatibility).
- Independent third-party cryptographic and consensus security audit prior to any mainnet consideration.

---

## Contribution Guidelines

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. All pull requests must pass `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo audit`, and `cargo deny check`.

---

## License

BotCoin is licensed under the **MIT License** — see [LICENSE](LICENSE). [Bitcoin Core](https://github.com/bitcoin/bitcoin), used solely as an architectural reference, is also licensed under the MIT License; all Rust code in BotCoin is independently written.

---

## Security Disclosure

Please do **not** report security vulnerabilities in public GitHub issues. Follow the responsible disclosure procedure in [SECURITY.md](SECURITY.md).

---

## Current Limitations

- **No independent third-party audit yet**: Both BotCoin's protocol/consensus code and the `ml-dsa 0.1.3` / `ml-kem 0.3.8` RustCrypto crates have not yet received a public independent audit equivalent to mature libraries such as `aws-lc-rs`.
- **Transport TLS X.509 certificate**: Post-Quantum confidentiality is provided by TLS 1.3 `X25519MLKEM768` and Post-Quantum peer identity authentication is provided by `ML-DSA-65` `PeerAuth` channel-bound via `export_keying_material`; the ephemeral X.509 wrapper cert itself currently uses ECDSA P-384 until native ML-DSA X.509 certificates are supported by `rustls`/`rcgen`.
- **Legacy Ed25519 funds**: Any funds held on legacy v1 Ed25519 addresses remain vulnerable to a future cryptanalytically relevant quantum computer until migrated to a v2 ML-DSA-65 address via `wallet migrate-utxos`.
- **Wallet KDF**: At-rest encryption uses PBKDF2-HMAC-SHA256 (150,000 iterations) rather than a memory-hard KDF (Argon2id); strong passphrases are essential.
- **No public mainnet**: Mainnet parameters are defined in code for consensus determinism, but BotCoin is strictly for testnet and experimental evaluation.
