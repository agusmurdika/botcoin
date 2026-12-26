# BotCoin Quantum Threat Model

This threat model evaluates BotCoin against a **Cryptographically Relevant Quantum Computer (CRQC)** capable of executing Shor's algorithm (breaking discrete logarithm / ECC in polynomial time) and Grover's algorithm (quadratic speedup on unstructured search), alongside classical network/DoS adversaries.

## 1. Quantum Attack Surface Matrix

| Attack Scenario | Quantum Algorithm | Affected Component | BotCoin Mitigation | Residual Risk |
| :--- | :--- | :--- | :--- | :--- |
| **Forging Transaction Signatures** | Shor's algorithm | Ed25519 (v1) vs. ML-DSA-65 (v2) | Default PQ Wallet v2 & Tx v2 use NIST FIPS 204 **ML-DSA-65**; legacy output sunset blocks downgrades back to Ed25519 | Unmigrated legacy Ed25519 UTXOs remain vulnerable until migrated on-chain |
| **Address Preimage / Collision** | Grover / BHT | v1 160-bit hash vs. v2 256-bit commitment | PQ v2 addresses use full **256-bit domain-separated SHA-256d commitment** (~128-bit PQ preimage security) | Legacy v1 160-bit addresses have reduced quantum margin (~80-bit preimage) |
| **Harvest Now, Decrypt Later (P2P)** | Shor's algorithm on recorded TLS traffic | P2P TCP traffic | Mandatory TLS 1.3 **`X25519MLKEM768`** (RFC 10024) via `rustls` + `aws-lc-rs`; classical-only TLS rejected | Plaintext fallback if operator explicitly passes `--allow-insecure-plaintext-p2p` on testnet |
| **Quantum MITM / Peer Impersonation** | Shor's algorithm forging TLS ECDSA cert | P2P TLS authentication | Mutual **ML-DSA-65 `PeerAuth`** signing RFC 8446 `export_keying_material` + both TLS cert SHA-256 hashes + nonces | First-contact TOFU without pinned peer allowlist (mitigated on known seed peers via `pq_peer_id` verification) |
| **Wallet File Cracking** | Grover's algorithm | Encrypted wallet file on disk | 256-bit **ChaCha20-Poly1305** + PBKDF2-HMAC-SHA256 (150k iters, random salt/nonce) → ~128-bit PQ key security | Weak user passphrases remain vulnerable to classical & quantum dictionary attacks |
| **Quantum PoW Mining Speedup** | Grover's algorithm | SHA-256d PoW | Full 256-bit SHA-256d output retained; 720-block retargeting adapts difficulty to aggregate hashrate | Theoretical quadratic mining advantage for a dominant early CRQC (centralization / 51% risk); SHA-256d is not "quantum-immune" |

## 2. PQ-Specific Classical DoS Threats

Larger Post-Quantum keys and signatures introduce new classical resource-exhaustion vectors:

- **Signature Verification CPU Flood**: ML-DSA-65 verification is heavier than Ed25519 (~0.1–0.3 ms/verify in release vs. ~0.04 ms). Mitigated by `MAX_BLOCK_PQ_SIGOPS = 500` (~50–150 ms worst-case block verification) and `MAX_TX_SIZE = 100 KiB`.
- **Bandwidth & Memory Bloat**: A 1-in/2-out ML-DSA-65 tx is ~5.4 KiB canonical (~10.9 KiB JSON). Mitigated by `MAX_BLOCK_SIZE = 2 MiB`, `MAX_P2P_PAYLOAD_SIZE = 6 MiB` enforced before allocation, `DEFAULT_MAX_MEMPOOL_BYTES = 64 MiB` with ancestor-safe lowest-feerate eviction, `min_relay_fee_per_byte`, and per-peer frame + byte rate limits.
- **Implementation Side-Channels & Bugs**: Pure-Rust `ml-dsa 0.1.3` and `ml-kem 0.3.8` are relatively young crates not yet independently audited for production cryptocurrency deployment. Continuous fuzzing (`fuzz/`), KAT verification, and external cryptographic audit remain mandatory prior to any value-bearing mainnet.
