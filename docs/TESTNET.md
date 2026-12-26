# BotCoin Multi-Node Testnet Guide

This guide explains how to run an independent 3-node BotCoin testnet locally or across multiple computers.

> **Important:** Each node **must** have its own separate `--data` directory (its own `chain.redb` database). Never share a database directory between two running nodes.

## 1. Quick Launch: 3 Independent Nodes on One Machine

Build the release binary once:

```bash
cd botcoin
cargo build --release --bin botcoin-node
```

### Option A: Using the Helper Script

```bash
chmod +x scripts/run_3node_testnet.sh
./scripts/run_3node_testnet.sh testnet
```

### Option B: Manual Launch in 3 Terminals

**Terminal 1 — Node 1 (Bootstrap Seed):**
```bash
./target/release/botcoin-node --network testnet start \
  --p2p 127.0.0.1:29333 \
  --rpc 127.0.0.1:29332 \
  --data ./testnet-data/node1
```

**Terminal 2 — Node 2 (Connects to Node 1):**
```bash
./target/release/botcoin-node --network testnet start \
  --p2p 127.0.0.1:29334 \
  --rpc 127.0.0.1:29335 \
  --data ./testnet-data/node2 \
  --connect 127.0.0.1:29333
```

**Terminal 3 — Node 3 (Connects to Node 2, discovers Node 1 via `getaddr`/`addr`):**
```bash
./target/release/botcoin-node --network testnet start \
  --p2p 127.0.0.1:29336 \
  --rpc 127.0.0.1:29337 \
  --data ./testnet-data/node3 \
  --connect 127.0.0.1:29334
```

## 2. Create Wallets, Mine, Send & Verify Consensus Across All 3 Nodes

```bash
BIN=./target/release/botcoin-node

# Create encrypted local wallets (private keys stay strictly local)
$BIN --network testnet wallet create --output alice.json --passphrase "alice-pass"
$BIN --network testnet wallet create --output bob.json --passphrase "bob-pass"

# Mine 11 blocks on Node 1 (testnet coinbase maturity = 10 -> block 1 matures at height 11)
$BIN --network testnet mine \
  --rpc http://127.0.0.1:29332 \
  --wallet alice.json --passphrase "alice-pass" \
  --blocks 11 --threads 2

# Send 10 BOT from Alice to Bob (signed strictly locally, relayed over P2P to all 3 mempools)
BOB_ADDR=$($BIN --network testnet wallet address --wallet bob.json --passphrase "bob-pass")
$BIN --network testnet wallet send \
  --wallet alice.json --passphrase "alice-pass" \
  --to "$BOB_ADDR" --amount 10.0 \
  --rpc http://127.0.0.1:29332

# Confirm transaction on Node 2 -> propagates block 12 to Node 1 and Node 3
$BIN --network testnet mine \
  --rpc http://127.0.0.1:29335 \
  --wallet bob.json --passphrase "bob-pass" \
  --blocks 1 --threads 2

# Verify all 3 nodes agree on height, best_block_hash, chain_work, and utxo_count
$BIN --network testnet status --rpc http://127.0.0.1:29332
$BIN --network testnet status --rpc http://127.0.0.1:29335
$BIN --network testnet status --rpc http://127.0.0.1:29337
```

## 3. Running Multiple Nodes Across Different Computers (LAN / Internet)

1. **Firewall / Port Forwarding**:
   - Open TCP port **`29333`** (Testnet P2P) on each host that accepts inbound peers.
   - **Keep RPC port `29332` bound strictly to `127.0.0.1`** — never expose unauthenticated RPC directly to LAN or the public internet.
2. **Computer A (Seed Node, e.g. `192.168.1.10` or public IP):**
   ```bash
   botcoin-node --network testnet start \
     --p2p 0.0.0.0:29333 \
     --rpc 127.0.0.1:29332 \
     --data /var/lib/botcoin-testnet
   ```
3. **Computer B (Connects to Computer A):**
   ```bash
   botcoin-node --network testnet start \
     --p2p 0.0.0.0:29333 \
     --rpc 127.0.0.1:29332 \
     --data /var/lib/botcoin-testnet \
     --connect 192.168.1.10:29333
   ```
4. **Computer C (Connects to Computer A & Computer B):**
   ```bash
   botcoin-node --network testnet start \
     --p2p 0.0.0.0:29333 \
     --rpc 127.0.0.1:29332 \
     --data /var/lib/botcoin-testnet \
     --connect 192.168.1.10:29333 \
     --connect 192.168.1.11:29333
   ```
5. **Post-Quantum Transport Security (Default):** All inter-node P2P links strictly enforce **TLS 1.3 `X25519MLKEM768`** (IETF RFC 10024 via `rustls` + `aws-lc-rs`) bound to mutual **NIST FIPS 204 `ML-DSA-65`** peer authentication. Verify live peer encryption with `botcoin-node --network testnet peers --rpc http://127.0.0.1:29332`.
6. **Full Cross-Device LAN & WAN Guide:** See [CROSS_DEVICE_TESTNET.md](CROSS_DEVICE_TESTNET.md) for Fedora/Linux installation, firewall setup (`firewalld`/`ufw`), 3-computer LAN test steps, and WAN internet peer setup.

## 4. Testing Restart, Recovery & Lagging Node Catch-Up

1. Stop Node 3 (`Ctrl+C`).
2. Mine several blocks on Node 1 so Node 1 and Node 2 advance ahead of Node 3.
3. Restart Node 3 pointing to the same `--data ./testnet-data/node3` directory.
   - Node 3 loads its persisted state quickly from `chain.redb` without replaying historical signatures.
   - Its background maintenance loop reconnects to `--connect` peers, detects it is behind, and synchronizes all missed blocks automatically via `getheaders` / `getdata`.
4. Verify integrity at any time with:
   ```bash
   botcoin-node --network testnet verify-chain --data ./testnet-data/node3
   ```
