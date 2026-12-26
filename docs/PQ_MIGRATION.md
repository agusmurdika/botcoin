# BotCoin Post-Quantum Consensus & UTXO Migration Guide

## 1. Compatibility & Genesis Preservation

BotCoin preserves full backward compatibility with its existing chain identity:
- **Genesis blocks, network magics (`BOTM`/`BOTT`/`BOTR`), 88-byte block headers, SHA-256d PoW, and historical v1 transaction serialization are NOT modified.**
- Existing `redb` databases and legacy Ed25519 wallet files continue to load without data loss.

## 2. Versioned Consensus Activation Schedule

| Network | `pq_activation_height` | `legacy_output_sunset_height` | Behavior |
| :--- | :--- | :--- | :--- |
| **Mainnet** | `10,000` | `50,000` | Pre-10k: v1 only; 10k–49,999: v1 + PQ v2 mixed blocks & migration; ≥50k: NO new legacy Ed25519 outputs |
| **Testnet** | `1` | `100` | PQ active from block 1; legacy outputs sunset at height 100 |
| **Regtest** | `0` | `None` (configurable) | PQ active immediately for local testing |

### Rules by Phase
1. **Pre-Activation (`height < pq_activation_height`)**: Only historical v1 transactions and legacy v1 addresses are valid. Any v2 transaction or PQ v2 address is rejected by consensus.
2. **Transition Window (`pq_activation_height <= height < sunset`)**: Both legacy v1 and PQ v2 transactions (and mixed blocks containing both) are valid. Users should create PQ Wallet v2 wallets and sweep legacy UTXOs into PQ v2 addresses.
3. **Post-Sunset (`height >= legacy_output_sunset_height`)**:
   - **No Downgrade Rule**: Creating **any new output** (regular or coinbase) paying a quantum-vulnerable legacy Ed25519 address is **rejected by consensus**.
   - **Safe Migration Window Remains Open**: Existing unspent legacy Ed25519 UTXOs can still be spent inside a **v2 transaction** whose outputs go exclusively to PQ ML-DSA-65 v2 addresses.

## 3. Quantum Risk Notice for Unmigrated Legacy UTXOs

> **Warning:** Legacy Ed25519 UTXOs remain vulnerable to a future Cryptographically Relevant Quantum Computer (CRQC) running Shor's algorithm **until they are migrated on-chain to a PQ ML-DSA-65 v2 address**. Any legacy address whose Ed25519 public key has already been exposed on-chain (e.g., via address reuse) is at immediate risk once a CRQC exists; unspent legacy addresses with unexposed public keys are also exposed in the mempool window when eventually spent.

## 4. Step-by-Step UTXO Migration Workflow

1. Create a new encrypted **BotCoin PQ Wallet v2** (ML-DSA-65):
   ```bash
   botcoin-node --network testnet wallet create --output pq-wallet.json --passphrase "your-secret"
   PQ_ADDR=$(botcoin-node --network testnet wallet address --wallet pq-wallet.json --passphrase "your-secret")
   ```
2. Sweep all mature UTXOs from your legacy Ed25519 wallet into `$PQ_ADDR` (signed locally, private key never leaves your machine):
   ```bash
   botcoin-node --network testnet wallet migrate-utxos \
     --legacy-wallet old-ed25519-wallet.json \
     --to-pq-address "$PQ_ADDR" \
     --rpc http://127.0.0.1:29332
   ```
3. Confirm the migration transaction on-chain and verify that your legacy address balance is `0.00000000 BOT` while your PQ ML-DSA-65 address holds the migrated balance.
4. Keep an offline backup of your old wallet only for historical records; use your new PQ Wallet v2 exclusively going forward.
