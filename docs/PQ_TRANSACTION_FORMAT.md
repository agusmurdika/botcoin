# BotCoin Post-Quantum Address & Transaction Format Specification

## 1. Address Formats (Bech32m / BIP-350)

BotCoin uses Bech32m with distinct per-network HRPs (`bot`, `tbot`, `rbot`) and versioned payloads:

| Version | Algorithm ID | Payload Size | Commitment | Quantum Status |
| :--- | :--- | :--- | :--- | :--- |
| `0x01` (Legacy) | implicit `Ed25519 (0x01)` | 21 bytes `[0x01 \|\| hash160]` | `SHA256d("BotCoin-Addr-v1" \|\| pk_32)[0..20]` | **Legacy / Vulnerable** |
| `0x02` (PQ v2) | `MlDsa65 (0x02)` | 34 bytes `[0x02 \|\| 0x02 \|\| hash256]` | `SHA256d("BotCoin-Addr-v2" \|\| magic \|\| 0x02 \|\| pk_1952)` | **Post-Quantum Ready** |

- **No 160-bit truncation in PQ v2**: Full 256-bit commitment preserves ~128-bit post-quantum preimage resistance.
- **No cross-network or cross-algorithm collision**: `network.magic()`, `version`, `alg_id`, payload length (21 vs. 34 bytes), and hash domain tag are all bound into the address.

## 2. Transaction Formats (`version = 1` vs. `version = 2`)

### Historical v1 (`TX_VERSION_LEGACY = 1`)
- Frozen bit-for-bit (`serialize_base`, `serialize_full`, `txid`, `sighash`) so Genesis blocks and historical v1 chains remain 100% valid.
- Permits only `Ed25519` inputs and v1 addresses.

### Post-Quantum v2 (`TX_VERSION_PQ = 2`)
- **Non-witness canonical `serialize_base()` (used for `txid`)**:
  `version(2) || input_count || [prev_txid || prev_vout || sequence || sig_alg_u8]* || output_count || [value || addr_len || addr]* || locktime || coinbase_flag || coinbase_data`
  Because signatures and public keys are excluded from `txid`, v2 transactions are **immune to signature malleability**.
- **Full canonical `serialize_full()` (used for `wtxid` and `serialized_size()`)**:
  Appends raw decoded binary witness bytes per input (`sig_alg || pk_len || pk_bytes || sig_len || sig_bytes`), ensuring ML-DSA-65 witnesses are weighted at their true binary footprint (`1,952 + 3,309 = 5,261` bytes/input) rather than 2x hex overhead.
- **Domain-Separated SigHash v2**:
  `SHA256d("BotCoin-SigHash-v2" || network.magic() || sig_alg_u8 || serialize_base() || input_index_le || spent_value_le || spent_addr_len || spent_addr)`
- **ML-DSA-65 Context Binding (NIST FIPS 204 §5.2)**:
  `ctx = "BotCoin-MLDSA65-Tx-v2" || network.magic()` (25 bytes).
- **Strict Verification Rules**:
  - `input.sig_alg` MUST equal the spent UTXO address's algorithm (blocks cross-algorithm confusion).
  - Public key MUST hash to the exact 256-bit address commitment (`pq_pubkey_commitment`).
  - Lowercase canonical hex lengths enforced before decode (`3,904` hex chars pubkey, `6,618` hex chars signature).
  - Mixed-input v2 transactions allow spending legacy Ed25519 UTXOs to migrate funds into PQ v2 addresses.

## 3. DoS-Evaluated Size, Sigop & Fee Limits

| Parameter | Value | Rationale |
| :--- | :--- | :--- |
| Typical 1-in / 2-out ML-DSA-65 tx | ~5,430 B canonical (~10.9 KiB JSON) | `1,952 B` pk + `3,309 B` sig + headers/outputs |
| `MAX_TX_SIZE` | `100,000` bytes (100 KiB) | Allows up to ~18 PQ inputs per tx; bounds single-tx CPU/RAM |
| `MAX_BLOCK_SIZE` | `2,000,000` bytes (2 MiB) | ~350 PQ txs/block (~3 TPS); bounded bandwidth & storage |
| `MAX_BLOCK_PQ_SIGOPS` | `500` ML-DSA-65 verifications/block | Caps worst-case block CPU verification under ~150 ms on a laptop CPU |
| `DEFAULT_MAX_MEMPOOL_BYTES` | `64 MiB` (`5,000` tx cap) | Bounded RAM with lowest-feerate eviction (ancestor-safe) |
| `MAX_P2P_PAYLOAD_SIZE` | `6 MiB` | Safely transports JSON-encoded 2 MiB PQ block; checked before allocation |
| `min_relay_fee_per_byte` | `1` base unit / canonical byte | ~`5,430` base units minimum per PQ tx — prices witness bytes against spam |
