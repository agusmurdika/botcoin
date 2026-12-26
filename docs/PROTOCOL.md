# BotCoin Protocol Specification

BotCoin is an independent Proof-of-Work UTXO blockchain. It never shares network magic, genesis blocks, ports, or address prefixes with Bitcoin.

## 1. Network Parameters

| Parameter | Mainnet | Testnet | Regtest |
| :--- | :--- | :--- | :--- |
| Network ID | `botcoin-mainnet` | `botcoin-testnet` | `botcoin-regtest` |
| P2P Magic (4 bytes) | `BOTM` (`424f544d`) | `BOTT` (`424f5454`) | `BOTR` (`424f5452`) |
| Default P2P Port | `19333` | `29333` | `39333` |
| Default RPC Port | `19332` | `29332` | `39332` |
| Bech32m Address HRP | `bot` (`bot1...`) | `tbot` (`tbot1...`) | `rbot` (`rbot1...`) |
| Target Block Interval | 120 seconds | 120 seconds | 120 seconds |
| Difficulty Retarget Interval | 720 blocks (~24h) | 144 blocks | 10 blocks (disabled) |
| Initial Block Subsidy | 25 BOT (`2_500_000_000`) | 25 BOT | 25 BOT |
| Halving Interval | 420,000 blocks | 420,000 blocks | 150 blocks |
| Maximum Nominal Supply | 21,000,000 BOT | 21,000,000 BOT | 21,000,000 BOT |
| Coinbase Maturity | 100 blocks | 10 blocks | 2 blocks |
| PoW Limit (`nBits`) | `0x1e0fffff` | `0x1f0fffff` | `0x207fffff` |
| Genesis Nonce | `2284626` | `854` | `1` |
| Genesis Hash | `0000042582b0605bc77ea5fb9d4219c09195349e3b6b218513cfd53020c0b6a7` | `0009d307565ae465a2bf8fcd4c0c2e0bf6c24cf528418270ce5aa3c4c56cb001` | `23ec9b30fd13c1d000038fa3ad24deb1e330d18697b0dd29e5932af35fe6d8bf` |

## 2. Canonical Block Header & Proof of Work

A `BlockHeader` is serialized in fixed 88-byte little-endian binary layout:
- `version: u32` (4 bytes)
- `previous_hash: [u8; 32]` (32 bytes)
- `merkle_root: [u8; 32]` (32 bytes)
- `timestamp: u64` (8 bytes)
- `bits: u32` (4 bytes, Bitcoin-style compact 256-bit target)
- `nonce: u64` (8 bytes)

Block hash = `SHA256(SHA256(header_88_bytes))`. A block is PoW-valid iff `U256::from_be_bytes(hash) <= target(bits) <= pow_limit`.
Cumulative chainwork per block is `(~target / (target + 1)) + 1`. Fork choice always selects the consensus-valid chain with strictly highest cumulative chainwork.

## 3. Difficulty Adjustment & Timestamp Consensus

- At every multiple of `difficulty_interval`, the target scales by `actual_timespan / target_timespan`, clamped to `[target_timespan / 4, target_timespan * 4]` and capped at `pow_limit`.
- Block timestamps must satisfy `timestamp > MedianTimePast(prev_11_blocks)` and `timestamp <= now + 7200`.
- When BIP-94 timewarp protection is enabled, the first block of a new difficulty period cannot set a timestamp more than 600 seconds earlier than the last block of the previous period, and retarget calculations anchor on the first block's `bits`.

## 4. Addresses, Cryptography & Transactions

- **Keys**: Deterministic Ed25519 keys derived via HMAC-SHA512 (`"BotCoin-HD-Ed25519-v1" || magic || index`) from a 256-bit master seed backed up as a 24-word BIP-39 phrase.
- **Address**: Bech32m (BIP-350) over `[version=0x01 || SHA256d("BotCoin-Addr-v1" || pubkey)[0..20]]`.
- **TXID**: `SHA256d("BotCoin-TxId-v1" || non_witness_base_bytes)` (immune to signature malleability).
- **SigHash**: `SHA256d("BotCoin-SigHash-v1" || magic || base_bytes || input_index || spent_value || spent_address)`.
- **Verification**: Strict Ed25519 verification (`verify_strict`), canonical lowercase hex witness enforcement, coinbase empty-witness rule, duplicate input rejection (CVE-2018-17144), overflow check (CVE-2010-5139), Merkle mutation rejection (CVE-2012-2459), locktime finality, and coinbase maturity enforcement.

## 5. P2P Wire Protocol

Every TCP P2P frame begins with a 24-byte binary header:
- `magic` (4 bytes): must equal local network magic.
- `command` (12 bytes): ASCII command name, zero-padded (non-zero trailing padding rejected).
- `length` (4 bytes LE): payload byte length, strictly `<= 2 MiB`.
- `checksum` (4 bytes): `SHA256d(payload)[0..4]`.
- `payload` (`length` bytes): UTF-8 JSON representation of `NetMessage`.

Handshake requires mutually validated `version` (checking `protocol_version`, `network`, `genesis_hash`, and non-self `nonce`) followed by `verack`. Synchronization uses Bitcoin Core-style exponential-backoff block locators with `getheaders` / `headers` / `getdata` / `block`, alongside `inv` / `tx` / `mempool` gossip, `getaddr` / `addr` peer discovery, `ping` / `pong` keepalive, automatic seed reconnection, dual frame/byte rate limiting, per-IP limits, and misbehavior bans.

> **Transport notice:** P2P connections currently use unencrypted plaintext TCP. See [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md).
