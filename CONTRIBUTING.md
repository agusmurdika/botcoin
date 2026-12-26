# Contributing to BotCoin

Thank you for your interest in contributing to BotCoin!

## Core Engineering Principles

1. **Security & Correctness First**: Never weaken cryptographic verification, disable Post-Quantum defaults (`ML-DSA-65` / `X25519MLKEM768`), or bypass consensus checks.
2. **Consensus Stability**: Never alter genesis blocks, network magic (`BOTM`/`BOTT`/`BOTR`), header serialization, or historical v1 transaction compatibility without an explicit versioned consensus proposal and regression tests.
3. **No Custom Cryptography**: Use vetted, actively maintained Rust/C cryptographic libraries (`ml-dsa`, `ml-kem`, `aws-lc-rs`, `rustls`, `ed25519-dalek`, `sha2`, `chacha20poly1305`).
4. **Honest Documentation**: Document limitations clearly; never add mock implementations or fabricated benchmarks.

## Local Development Workflow

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/agusmurdika/botcoin.git
   cd botcoin
   ```
2. Create a feature or bugfix branch from `main`:
   ```bash
   git checkout -b fix/your-change
   ```
3. Run the full quality gate before submitting a pull request:
   ```bash
   cargo fmt --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo metadata --locked --format-version 1 > /dev/null
   cargo audit
   cargo deny check
   ```
4. For parser, consensus, wallet, or P2P changes, run the relevant `cargo-fuzz` target under `fuzz/`:
   ```bash
   cargo +nightly fuzz run p2p_parser -- -max_total_time=30
   ```
   and include a regression test for any bug fixed.

## Pull Request Checklist

- Clear description of the problem solved and any consensus/protocol implications.
- All CI checks (`security.yml`) pass without warnings or skipped tests.
- Documentation updated if CLI flags, RPC fields, or protocol behavior changed.
- Zero private keys, wallet files, databases (`*.redb`), or personal paths included in the diff.
