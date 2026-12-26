# BotCoin Security Architecture & Status

> **Important:** Passing unit, property, fuzz, and integration tests does **not** constitute a formal security guarantee. BotCoin has not yet received an independent third-party cryptographic or protocol audit and must **not** be deployed to a value-bearing public mainnet yet.

## 1. Consensus & Cryptographic Protections

- **Proof of Work & Retargeting**: Exact 256-bit unsigned integer arithmetic (`U256`), compact `nBits` negative/overflow checks, 320-bit overflow-free retarget math clamped to `[target_timespan / 4, target_timespan * 4]`, cumulative chainwork fork choice (`(~target / (target + 1)) + 1`), and BIP-94 style timewarp protection.
- **Transaction & Signature Safety**:
  - Ed25519 strict verification (`ed25519-dalek::VerifyingKey::verify_strict`) rejecting small-order keys and malleable signatures.
  - Strict canonical lowercase hex length enforcement (`64` hex chars pubkey, `128` hex chars signature) before decoding.
  - Domain-separated sighash committing to network magic, all inputs/outputs/locktime, input index, and spent output value/address (blocks cross-network replay and substitution attacks).
  - Malleability-resistant `txid` (excludes signatures/public keys).
  - Duplicate input rejection (CVE-2018-17144), value overflow checks (CVE-2010-5139), Merkle mutation rejection (CVE-2012-2459), BIP-34 coinbase height uniqueness, BIP-30 duplicate outpoint checks, coinbase witness-bloat prohibition, and coinbase maturity enforcement.
- **Invalid Fork Subtree Pruning**: When a heavier side branch fails contextual validation during reorganization, the exact invalid block **and all its descendants** are marked permanently invalid and pruned from memory and `redb`, leaving the active chain and UTXO set untouched.
- **Mempool Safety**: Enforces strict double-spend rejection (`spent_outpoints`), minimum relay fee, count/byte limits, and ancestor-aware eviction (eviction never removes a parent of an incoming transaction).

## 2. Wallet & Key Security

- Private keys are generated from OS CSPRNG (`OsRng`), derived deterministically per network via HMAC-SHA512, zeroized in memory on drop (`zeroize`), and written with Unix `0600` permissions.
- Optional at-rest encryption uses PBKDF2-HMAC-SHA256 (150,000 iterations, random 128-bit salt) + ChaCha20-Poly1305 AEAD (random 96-bit nonce).
- **Private keys are never transmitted over P2P or HTTP RPC.** `wallet send` fetches public UTXOs via RPC, builds and signs transactions strictly locally, and submits only the signed transaction.

## 3. P2P & RPC Hardening

- **Network Isolation**: Distinct 4-byte network magic (`BOTM`/`BOTT`/`BOTR`), distinct default ports (`19333`/`29333`/`39333`), distinct genesis blocks, and distinct Bech32m address prefixes (`bot`/`tbot`/`rbot`). Bitcoin peers and addresses are rejected immediately.
- **Framing & Resource Caps**: 24-byte authenticated frame header (`magic | cmd | len | sha256d_checksum`), 2 MiB hard payload limit checked before allocation, strict per-message list bounds, bounded per-peer `known_inv` (`10,000` entries), bounded orphan pool (`64` blocks with upfront PoW/size/Merkle validation), per-peer rate limiting (`400 frames / 10s` and `16 MiB / 10s`), per-IP connection caps (`3` public / `16` loopback), inbound/outbound caps (`48`/`16`), misbehavior scoring (`>= 100` -> disconnect + 15-minute IP ban).
- **RPC Loopback Enforcement**: HTTP RPC binds strictly to `127.0.0.1` by default and **refuses** non-loopback bindings unless `--allow-unsafe-public-rpc` is explicitly passed.

## 4. Known Security Limitations

1. **Unencrypted P2P Transport**: P2P frames are sent over plaintext TCP (similar to Bitcoin v1 transport). Passive network observers can inspect relayed transactions/blocks, and active MITM attackers can tamper with traffic (checksums catch corruption/mismatch, not authenticated peer identity). Encrypted P2P transport (analogous to BIP-324) is planned for a future milestone.
2. **No RPC Authentication**: RPC is designed for localhost-only access (`127.0.0.1`). Exposing RPC to any untrusted network without an authenticating reverse proxy / TLS tunnel is unsafe.
3. **No DNS Seeds / Eclipse Mitigations**: Testnet nodes rely on explicit `--connect` peers and `getaddr`/`addr` gossip; Eclipse-attack bucketing (netgroup `/16` diversity) is not yet implemented.
4. **No Continuous 24/7 Fuzzing Cluster Yet**: `cargo-fuzz` targets exist under `fuzz/`, and `proptest` fuzz harnesses run in `cargo test`, but continuous libFuzzer runs on nightly + sanitizers should be run for extended periods before any public launch.
