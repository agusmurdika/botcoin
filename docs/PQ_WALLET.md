# BotCoin Post-Quantum Wallet Specification (`BotCoin PQ Wallet v2`)

## 1. Overview

Starting in BotCoin v0.3.0, new wallets default to **BotCoin PQ Wallet v2**, using **NIST FIPS 204 ML-DSA-65** (NIST Security Category 3) as the primary digital signature algorithm and generating **Post-Quantum v2 Bech32m addresses** (256-bit public key commitment) by default.

## 2. Key Generation & Deterministic Derivation

1. **Master Entropy**: 256-bit seed generated from the OS CSPRNG (`rand::rngs::OsRng`) and encoded as a standard 24-word BIP-39 English recovery phrase.
2. **Domain-Separated Child Key Derivation**:
   - **PQ Wallet v2 (`ml-dsa-65`)**:
     `xi = HMAC-SHA512(master_seed, "BotCoin-HD-MLDSA65-v2" || network.magic() || index_le)[0..32]`
     `keypair = ML-DSA-65::KeyGen_internal(xi)` (FIPS 204 deterministic keygen)
   - **Legacy Wallet (`ed25519`)**:
     `sk = HMAC-SHA512(master_seed, "BotCoin-HD-Ed25519-v1" || network.magic() || index_le)[0..32]`
3. **Strict Recovery Isolation**: A legacy Ed25519 24-word mnemonic does **not** automatically derive ML-DSA-65 keys for the same funds. Recovering an old Ed25519 wallet requires passing `--legacy-ed25519` explicitly, after which UTXOs should be migrated on-chain to a new PQ ML-DSA-65 wallet.

## 3. On-Disk Wallet File Format (`version: 3`)

```json
{
  "version": 3,
  "wallet_format": "BotCoin-PQ-Wallet-v2",
  "network": "testnet",
  "algorithm": "ml-dsa-65",
  "encrypted": true,
  "kdf_salt_hex": "<16 random bytes>",
  "kdf_iterations": 150000,
  "nonce_hex": "<12 random bytes>",
  "ciphertext_hex": "<ChaCha20-Poly1305 AEAD ciphertext of 32-byte master seed>",
  "primary_address": "tbot1..."
}
```

- Legacy v2 files (`version: 2`, `algorithm` omitted -> defaults to `ed25519`) remain fully readable so existing wallets are never broken or deleted.
- Files are written atomically (`temp + fsync + rename`) with Unix `0600` permissions.

## 4. Symmetric At-Rest Encryption vs. Public-Key Security

- **At-Rest Wallet Encryption**: Uses **PBKDF2-HMAC-SHA256** (150,000 iterations, fresh 128-bit random salt) + **ChaCha20-Poly1305** (256-bit key, fresh 96-bit random nonce per save). Symmetric 256-bit AEAD provides ~128-bit security against Grover's algorithm and is **not** broken by Shor's algorithm.
- **Public-Key Transaction Security**: Protects on-chain UTXO ownership where public keys are revealed during spending. Classical Ed25519 is broken by Shor's algorithm; ML-DSA-65 replaces it with lattice-based post-quantum security.
- **Memory & Network Hygiene**: Master seeds, derived seeds, encryption keys, and ML-DSA-65 keypairs implement `ZeroizeOnDrop`. Private keys are **never** logged and **never** transmitted over RPC or P2P — all signing occurs strictly locally.

## 5. CLI Usage

```bash
# Create default encrypted PQ ML-DSA-65 wallet
botcoin-node --network testnet wallet create --output pq-alice.json --passphrase "strong-secret"

# Backup 24-word recovery phrase
botcoin-node --network testnet wallet backup --wallet pq-alice.json --passphrase "strong-secret"

# Recover PQ ML-DSA-65 wallet
botcoin-node --network testnet wallet recover --phrase "<24 words>" --output pq-restored.json --passphrase "strong-secret"

# Recover legacy Ed25519 wallet explicitly (for migration only)
botcoin-node --network testnet wallet recover --legacy-ed25519 --phrase "<legacy 24 words>" --output legacy.json

# Migrate legacy Ed25519 UTXOs to a PQ ML-DSA-65 address
PQ_ADDR=$(botcoin-node --network testnet wallet address --wallet pq-alice.json --passphrase "strong-secret")
botcoin-node --network testnet wallet migrate-utxos \
  --legacy-wallet legacy.json --to-pq-address "$PQ_ADDR" --rpc http://127.0.0.1:29332
```
