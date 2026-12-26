# BotCoin Post-Quantum Security Architecture & Cryptography Inventory

> **Security disclaimer:** BotCoin implements NIST-standardized Post-Quantum Cryptography (`ML-DSA-65`, `ML-KEM-768`, and `X25519MLKEM768` TLS 1.3), but it is **NOT** claimed to be immune to all quantum or classical attacks. Neither BotCoin nor the RustCrypto `ml-dsa` / `ml-kem` crates have undergone a full independent third-party audit for production value-bearing use. Do not deploy to mainnet.

## 1. Full Cryptography Inventory

Every cryptographic primitive across `botcoin-core` and `botcoin-node` was audited and classified by quantum resistance:

| Component | Algorithm / Library | Purpose in BotCoin | Quantum Threat | Status in BotCoin v0.3 |
| :--- | :--- | :--- | :--- | :--- |
| **PQ Transaction & Peer Auth Signatures** | **ML-DSA-65** (NIST FIPS 204, `ml-dsa 0.1.3`) | Primary v2 tx signing & mutual P2P `PeerAuth` identity | **Resistant** (NIST Category 3, lattice MLWE/MSIS) | **Primary / Default** |
| **PQ P2P Key Exchange** | **X25519MLKEM768** (IETF RFC 10024, `rustls 0.23.49` + `aws-lc-rs 1.20.0`) | Hybrid PQ/T TLS 1.3 key exchange for all P2P traffic | **Resistant** against HNDL (ML-KEM-768 FIPS 203 + X25519) | **Enforced (`PqStrict` default)** |
| **PQ Standalone KEM** | **ML-KEM-768** (NIST FIPS 203, `ml-kem 0.3.8`) | NIST KAT verification & PQ KEM primitives | **Resistant** (NIST Category 3) | **Integrated & KAT-tested** |
| **Legacy Signatures** | **Ed25519** (`ed25519-dalek 2.2.0`) | Historical v1 tx verification & legacy-to-PQ UTXO migration | **VULNERABLE** (Shor's algorithm breaks ECDLP) | **Legacy only; sunset enforced** |
| **TLS Transport Certificate** | **ECDSA P-384** (`rcgen 0.14.12` + `aws-lc-rs`) | Ephemeral TLS 1.3 X.509 framing | **VULNERABLE alone** to quantum cert forgery | **Mitigated:** mutual ML-DSA-65 `PeerAuth` signs TLS exporter secret + cert hashes |
| **PoW, Merkle, TXID, Address Commitment** | **SHA-256 / SHA-256d** (`sha2 0.10.9`) | Block PoW, Merkle tree, txid, 256-bit v2 address commitment | **Grover quadratic speedup** (~128-bit preimage, ~85–128-bit collision) | **Adequate with 256-bit full output; no truncation in v2** |
| **Legacy Address Hash** | **Truncated SHA-256d (160-bit)** | Legacy v1 Ed25519 addresses | Reduced (~80-bit Grover preimage + broken Ed25519) | **Legacy only; replaced by 256-bit v2** |
| **Wallet Key Derivation** | **HMAC-SHA512** (`hmac 0.12.1`, `sha2 0.10.9`) | Deterministic HD seed derivation (`BotCoin-HD-MLDSA65-v2`) | **Resistant** (~256-bit post-quantum security) | **Retained with domain separation** |
| **Wallet KDF & Encryption** | **PBKDF2-HMAC-SHA256** (150k iters) + **ChaCha20-Poly1305** | At-rest wallet seed encryption (`0600`) | **Adequate** (~128-bit PQ symmetric security vs Grover) | **Retained (symmetric ≠ public-key)** |
| **CSPRNG** | **OS CSPRNG** (`rand::rngs::OsRng` / `getrandom`) | Master seeds, salts, nonces, ephemeral keys | **Information-theoretic** (entropy source) | **Retained** |

## 2. Standards & Dependencies Audit

- **NIST FIPS 203 (ML-KEM-768)**: RustCrypto `ml-kem 0.3.8` (`Apache-2.0 OR MIT`), pure Rust with `zeroize`. Verified against official NIST ACVP `ML-KEM-keyGen-FIPS203` (`tcId: 26`). *Audit status: actively maintained by RustCrypto, not yet independently formally audited.*
- **NIST FIPS 204 (ML-DSA-65)**: RustCrypto `ml-dsa 0.1.3` (`Apache-2.0 OR MIT`), pure Rust with `zeroize`. Verified against official NIST ACVP `ML-DSA-keyGen-FIPS204` (`tcId: 26`). *Audit status: actively maintained by RustCrypto, not yet independently formally audited.*
- **IETF RFC 10024 (`X25519MLKEM768` TLS 1.3)**: `rustls 0.23.49` + `tokio-rustls 0.26.6` + `aws-lc-rs 1.20.0` (AWS-LC C/ASM cryptography; FIPS-validated lineage, `ring` provider disabled for TLS).
- **Supply Chain Controls**: `deny.toml` (`cargo-deny` policy banning wildcards, unknown registries/git sources, yanked/unsound crates) and `.github/workflows/security.yml` running `cargo-audit`, `cargo-deny`, `cargo fmt`, `cargo clippy -D warnings`, and `cargo test --locked`.

## 3. SHA-256d Proof of Work Analysis (Classical vs. Quantum)

BotCoin retains **SHA-256d** (full 256-bit output, zero truncation) and preserves existing Genesis blocks:

- **Preimage Resistance**: Classical $2^{256}$ work; Grover's algorithm reduces unstructured preimage search to $O(2^{128})$ sequential quantum evaluations (still infeasible for any realistic physical computer due to circuit depth and error-correction overhead).
- **Collision Resistance**: Classical birthday bound $2^{128}$; Brassard–Høyer–Tapp (BHT) quantum bound $O(2^{85.3})$ requires impractical $O(2^{85})$ quantum RAM (qRAM), while realistic memory-bounded CNS attacks approach $O(2^{102})$–$O(2^{128})$.
- **Proof-of-Work Mining Advantage**: Grover provides a theoretical quadratic speedup ($\sqrt{D}$ evaluations for target difficulty $D$), **NOT** an exponential break like Shor's algorithm on ECC. Because quantum gates run orders of magnitude slower than classical SHA-256 ASICs and Grover parallelizes poorly ($\sqrt{N}$ reduction requires serial depth), practical quantum mining advantage only emerges if quantum gate speeds + logical error correction close many orders of magnitude. Even then, difficulty retargeting automatically raises $D$ to maintain the 120s target interval, though a single dominant quantum miner would pose a 51% centralization risk.
- **Conclusion**: SHA-256d is **not completely immune** to quantum speedup, but retains strong practical security; changing the PoW algorithm or Genesis block without a formal consensus specification is unnecessary and intentionally avoided.

## 4. Known Limitations & Unfinished Security Work

1. Independent third-party security audit of `botcoin-core`, `botcoin-node`, `ml-dsa`, and `ml-kem` has not been performed.
2. `cargo-audit` / `cargo-deny` / `cargo-fuzz` (libFuzzer) binaries are not installed in this local host environment (config and 7 fuzz targets are committed and ready for CI / nightly runs).
3. Legacy Ed25519 UTXOs remain exposed to Shor's algorithm until holders actively migrate them to PQ v2 addresses (especially if their public key has been revealed on-chain).
4. Pure PQ X.509 TLS certificates (`ML-DSA` in TLS `CertificateVerify` per draft IETF specs) are not yet universally supported across `rustls`/`rcgen` default verifiers; BotCoin achieves PQ peer authentication via mutual ML-DSA-65 `PeerAuth` cryptographically bound to the TLS 1.3 `X25519MLKEM768` exporter secret and peer certificate fingerprints.
