# BotCoin v0.3.0 — Post-Quantum-Ready Testnet Release (Pre-Release)

> **Security & Testnet Notice:** BotCoin `v0.3.0` is a **testnet** release. It has **not** undergone an independent third-party security audit. Do **not** deploy to mainnet or secure real funds.

## Highlights

- **NIST FIPS 204 ML-DSA-65** digital signatures (`ml-dsa 0.1.3`) for v2 transactions, Bech32m v2 256-bit address commitments, and mutual P2P peer authentication — verified against official NIST ACVP KeyGen, SigGen, and SigVer KATs.
- **NIST FIPS 203 ML-KEM-768** + **IETF RFC 10024 TLS 1.3 `X25519MLKEM768`** (`rustls 0.23.49` + `aws-lc-rs 1.20.0`, zero TLS 1.2, zero `ring`) enforced strictly on all P2P links (`PqStrict`), channel-bound via RFC 8446 `export_keying_material`.
- **BotCoin PQ Wallet v2**: Encrypted local deterministic wallet (`PBKDF2-HMAC-SHA256` 150k + `ChaCha20-Poly1305`, `0600`, zeroization), mnemonic domain isolation from legacy Ed25519 wallets, and `wallet migrate-utxos` sweeping.
- **ACID `redb` Blockchain Database**: Atomic UTXO/index/undo commits, fast startup, crash recovery, and safe legacy JSON migration.
- **Cross-Device LAN/WAN & Android ARM64 Termux**: Native ARM64 Android binary (API 24+, 16 KB aligned), loopback-enforced RPC (`127.0.0.1`), `--connect` IPv4/IPv6/DDNS bootstrap, `--external-addr`, `botcoin-node peers`, and `utxo_set_hash`.

## Supported Platforms & Artifacts

| OS | Architecture | Artifact |
|---|---|---|
| Linux | `x86_64` | `botcoin-v0.3.0-x86_64-unknown-linux-gnu.tar.gz`, `botcoin_0.3.0_amd64.deb` |
| Linux | `aarch64` (ARM64) | `botcoin-v0.3.0-aarch64-unknown-linux-gnu.tar.gz`, `botcoin_0.3.0_arm64.deb` |
| Android (Termux) | `aarch64` (ARM64, API 24+) | `botcoin-node-android-aarch64`, `botcoin-v0.3.0-aarch64-linux-android-termux.tar.gz`, `INSTALL-TERMUX.md` |
| Windows | `x86_64` | `botcoin-v0.3.0-x86_64-pc-windows-msvc.zip` |
| Windows | `aarch64` (ARM64) | `botcoin-v0.3.0-aarch64-pc-windows-msvc.zip` |
| macOS | `aarch64` (Apple Silicon) | `botcoin-v0.3.0-aarch64-apple-darwin.tar.gz`, `botcoin-v0.3.0-aarch64-apple-darwin.dmg` |
| macOS | `x86_64` (Intel) | `botcoin-v0.3.0-x86_64-apple-darwin.tar.gz`, `botcoin-v0.3.0-x86_64-apple-darwin.dmg` |
| FreeBSD (Experimental) | `x86_64` | `botcoin-v0.3.0-x86_64-unknown-freebsd.tar.gz` (when CI VM succeeds) |

## Checksum Verification

Always verify downloaded artifacts against `SHA256SUMS`:

```bash
sha256sum -c --ignore-missing SHA256SUMS
```

## Quick Install

- **Linux**: Extract `.tar.gz` (or install `.deb` with `sudo apt install ./botcoin_0.3.0_amd64.deb`) and run `botcoin-node --version`.
- **Android (Termux)**: Follow `INSTALL-TERMUX.md` — keep binary, `chain.redb`, and encrypted wallet inside `$HOME` (not `/sdcard`).
- **Windows**: Extract `.zip` and run `botcoin-node.exe --version` in PowerShell.
- **macOS**: Extract `.tar.gz` or mount `.dmg` and run `./botcoin-node --version`.
