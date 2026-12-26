# BotCoin Threat Model

This document summarizes the key adversarial threats considered during BotCoin testnet hardening, the implemented mitigations, and residual risks.

## 1. Consensus & Ledger Integrity Threats

| Threat | Attack Vector | Mitigation in BotCoin | Residual Risk |
| :--- | :--- | :--- | :--- |
| **Double Spending** | Spending the same UTXO twice in mempool, same block, or across blocks | Mempool `spent_outpoints` conflict rejection; `UtxoSet::remove` during block connect; CVE-2018-17144 duplicate input check | 51% PoW reorg can reverse shallow confirmations (inherent to Nakamoto PoW) |
| **Inflation / Supply Overflow** | Output `u64` wrap (CVE-2010-5139), coinbase overpaying subsidy+fees, immature coinbase spend | Checked arithmetic (`checked_add`), `value <= MAX_SUPPLY`, `coinbase <= subsidy + fees`, cumulative `total_issued <= MAX_SUPPLY`, maturity checks | Low within current rules; needs external audit |
| **Merkle Tree Mutation** | Duplicate tail/inner transactions yielding identical Merkle root (CVE-2012-2459) | `compute_merkle_root` detects adjacent equal hashes at every level and rejects mutated blocks | Mitigated |
| **Timestamp & Difficulty Manipulation** | Timewarp attacks across retarget epochs or future timestamp skew | Median Time Past (`> MTP(11)`), future drift cap (`<= now + 2h`), 4x retarget clamp, BIP-94 timewarp protection (`MAX_TIMEWARP_SECS = 600`) | Low-hashrate testnet remains vulnerable to selfish mining / burst hashrate |
| **Invalid Fork Poisoning** | Attacker builds a heavier side chain atop an invalid block to corrupt state or stall sync | Candidate reorg plan executes without mutating active state; on failure, exact invalid block and all descendants are pruned & persisted in `invalid_blocks` | Mitigated |
| **Cross-Network Replay** | Replaying a testnet/regtest signature on mainnet (or vice versa) | Domain-separated sighash includes 4-byte `network.magic()`; Bech32m HRP enforces strict network separation | Mitigated |

## 2. Network & Resource Exhaustion (DoS) Threats

| Threat | Attack Vector | Mitigation in BotCoin | Residual Risk |
| :--- | :--- | :--- | :--- |
| **Memory Exhaustion (OOM)** | Oversized TCP frames, unbounded `known_inv`, garbage orphan flood, mempool spam | 2 MiB hard frame limit before allocation; `BoundedHashSet` (`10,000`); bounded orphan pool (`64`) with PoW/size/Merkle pre-check; mempool byte/tx caps + min relay fee + ancestor-safe eviction | Disk growth over long chains (pruning not yet implemented) |
| **Connection Slot Exhaustion / Sybil Flood** | Single IP opens hundreds of TCP connections | `MAX_INBOUND_PEERS = 48`, `MAX_PEERS_PER_PUBLIC_IP = 3`, handshake timeout (`10s`), idle timeout (`120s`), misbehavior scoring (`>= 100` -> 15m IP ban) | Multi-IP botnet / Eclipse attack without `/16` subnet bucketing |
| **Bandwidth / CPU Flood** | Rapid invalid frames, blocks, or transactions | Dual sliding-window rate limiter (`400 frames / 10s`, `16 MiB / 10s`), duplicate suppression, invalid-block caching | Unencrypted TCP allows on-path traffic injection/inspection |
| **Unauthenticated RPC Abuse** | Exposed RPC node queried or abused remotely | RPC strictly enforces loopback binding (`127.0.0.1` / `::1`) unless `--allow-unsafe-public-rpc` is explicitly passed | Operator misconfiguration if flag is overridden without firewall/auth proxy |

## 3. Storage & Operational Threats

| Threat | Attack Vector | Mitigation in BotCoin | Residual Risk |
| :--- | :--- | :--- | :--- |
| **Crash / Power-Loss Corruption** | Process crash mid-block or mid-reorg leaving UTXO and height index inconsistent | Single ACID `redb::WriteTransaction` per block/reorg with Copy-on-Write + `fsync` | Hardware disk bit-rot (mitigate with OS checksummed FS & periodic `verify-chain`) |
| **Migration Data Loss** | Interrupted or faulty JSON-to-`redb` migration | Automatic `fsync`-ed backup copy, temp-file atomic commit, full genesis-to-tip replay verification before finalizing; original JSON never deleted | Mitigated |
| **Wallet Key Theft** | Reading wallet file on shared disk or sniffing network | Unix `0600` file permissions, optional PBKDF2 + ChaCha20-Poly1305 AEAD encryption, `zeroize` in RAM, strictly local signing | Compromised host OS / keylogger can still capture passphrase or unlocked RAM |
