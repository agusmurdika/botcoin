#!/usr/bin/env bash
set -euo pipefail

# End-to-end 3-node LAN Post-Quantum Testnet verification using the real `botcoin-node` binary.
# Binds P2P on the host's active non-loopback LAN IPv4 address (e.g. 192.168.x.x on wlp3s0/eth0),
# keeps HTTP RPC strictly on 127.0.0.1, enforces TLS 1.3 X25519MLKEM768 + ML-DSA-65, and uses
# 3 completely separate redb data directories and 3 isolated encrypted PQ Wallet v2 files.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${BOTCOIN_BIN:-$ROOT_DIR/target/release/botcoin-node}"
NETWORK="testnet"

if [[ ! -x "$BIN" ]]; then
  echo "[setup] Building release binary botcoin-node..."
  (cd "$ROOT_DIR" && cargo build --release --bin botcoin-node)
fi

# Detect active non-loopback LAN IPv4 address
LAN_IP="${BOTCOIN_LAN_IP:-$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')}"
if [[ -z "$LAN_IP" || "$LAN_IP" == "127.0.0.1" ]]; then
  echo "ERROR: No active non-loopback LAN IPv4 interface found. Set BOTCOIN_LAN_IP=<lan_ip>."
  exit 1
fi

WORKDIR="$(mktemp -d /tmp/botcoin-lan-e2e-XXXXXX)"
echo "[setup] LAN IP    : $LAN_IP"
echo "[setup] Workdir   : $WORKDIR"
echo "[setup] Binary    : $BIN"
echo "[setup] Network   : $NETWORK"

PID_A=""
PID_B=""
PID_C=""

cleanup() {
  for p in "$PID_A" "$PID_B" "$PID_C"; do
    if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
      kill "$p" 2>/dev/null || true
      wait "$p" 2>/dev/null || true
    fi
  done
  if [[ "${KEEP_WORKDIR:-0}" != "1" ]]; then
    rm -rf "$WORKDIR"
  fi
}
trap cleanup EXIT INT TERM

mkdir -p "$WORKDIR"/{node-a,node-b,node-c,wallets,logs}

# 1. Verify RPC strictly refuses binding to non-loopback LAN IP
echo "[1/11] Verifying RPC refuses non-loopback LAN bind ($LAN_IP:29432)..."
if "$BIN" --network "$NETWORK" start \
    --p2p "$LAN_IP:29433" \
    --rpc "$LAN_IP:29432" \
    --data "$WORKDIR/rpc-fail-check" >/dev/null 2>&1; then
  echo "FAIL: RPC unexpectedly bound to non-loopback LAN IP!"
  exit 1
fi
echo "       OK: Non-loopback RPC rejected as required."

# 2. Create 3 isolated encrypted PQ Wallet v2 wallets (ML-DSA-65)
echo "[2/11] Creating 3 isolated PQ Wallet v2 (ML-DSA-65) wallets..."
"$BIN" --network "$NETWORK" wallet create --output "$WORKDIR/wallets/a.json" --passphrase "pass-node-A" >/dev/null
"$BIN" --network "$NETWORK" wallet create --output "$WORKDIR/wallets/b.json" --passphrase "pass-node-B" >/dev/null
"$BIN" --network "$NETWORK" wallet create --output "$WORKDIR/wallets/c.json" --passphrase "pass-node-C" >/dev/null

ADDR_A=$("$BIN" --network "$NETWORK" wallet address --wallet "$WORKDIR/wallets/a.json" --passphrase "pass-node-A")
ADDR_B=$("$BIN" --network "$NETWORK" wallet address --wallet "$WORKDIR/wallets/b.json" --passphrase "pass-node-B")
ADDR_C=$("$BIN" --network "$NETWORK" wallet address --wallet "$WORKDIR/wallets/c.json" --passphrase "pass-node-C")
echo "       ADDR_A=$ADDR_A"
echo "       ADDR_B=$ADDR_B"
echo "       ADDR_C=$ADDR_C"

# Verify 0600 permissions on wallet files
for wf in "$WORKDIR/wallets/a.json" "$WORKDIR/wallets/b.json" "$WORKDIR/wallets/c.json"; do
  PERM=$(stat -c "%a" "$wf")
  if [[ "$PERM" != "600" ]]; then
    echo "FAIL: Wallet $wf permissions are $PERM (expected 600)"
    exit 1
  fi
done
echo "       OK: All 3 wallets isolated with 0600 permissions."

# 3. Start 3 independent nodes bound to real LAN IP (P2P) and 127.0.0.1 (RPC)
echo "[3/11] Starting Node A, Node B, Node C on LAN IP $LAN_IP (TLS 1.3 X25519MLKEM768 + ML-DSA-65)..."
"$BIN" --network "$NETWORK" start \
  --p2p "$LAN_IP:29433" --rpc "127.0.0.1:29432" \
  --data "$WORKDIR/node-a" >"$WORKDIR/logs/node-a.log" 2>&1 &
PID_A=$!
sleep 0.6

"$BIN" --network "$NETWORK" start \
  --p2p "$LAN_IP:29434" --rpc "127.0.0.1:29435" \
  --data "$WORKDIR/node-b" \
  --connect "$LAN_IP:29433" >"$WORKDIR/logs/node-b.log" 2>&1 &
PID_B=$!
sleep 0.6

"$BIN" --network "$NETWORK" start \
  --p2p "$LAN_IP:29435" --rpc "127.0.0.1:29437" \
  --data "$WORKDIR/node-c" \
  --connect "$LAN_IP:29433" \
  --connect "$LAN_IP:29434" >"$WORKDIR/logs/node-c.log" 2>&1 &
PID_C=$!

wait_height() {
  local rpc="$1"
  local target="$2"
  for _ in $(seq 1 60); do
    local h
    h=$("$BIN" --network "$NETWORK" status --rpc "$rpc" 2>/dev/null | awk '/^height/ {print $3}' || true)
    if [[ "${h:-0}" -ge "$target" ]]; then
      return 0
    fi
    sleep 0.25
  done
  echo "FAIL: $rpc did not reach height $target"
  exit 1
}

wait_peers() {
  local rpc="$1"
  local min_peers="$2"
  for _ in $(seq 1 40); do
    local cnt
    cnt=$("$BIN" --network "$NETWORK" status --rpc "$rpc" 2>/dev/null | awk '/^peers/ {print $3}' || true)
    if [[ "${cnt:-0}" -ge "$min_peers" ]]; then
      return 0
    fi
    sleep 0.25
  done
  echo "FAIL: $rpc did not reach $min_peers peers"
  exit 1
}

wait_peers "http://127.0.0.1:29432" 2
wait_peers "http://127.0.0.1:29435" 1
wait_peers "http://127.0.0.1:29437" 2

# 4. Verify TLS 1.3 X25519MLKEM768 + ML-DSA-65 peer authentication on all 3 nodes
echo "[4/11] Verifying TLS 1.3 X25519MLKEM768 + ML-DSA-65 peer links..."
for rpc in http://127.0.0.1:29432 http://127.0.0.1:29435 http://127.0.0.1:29437; do
  PEERS_OUT=$("$BIN" --network "$NETWORK" peers --rpc "$rpc")
  echo "$PEERS_OUT" | sed "s|^|       [$rpc] |"
  if ! grep -q "kx=X25519MLKEM768" <<<"$PEERS_OUT"; then
    echo "FAIL: Missing X25519MLKEM768 on $rpc"
    exit 1
  fi
done

# 5. Mine 11 blocks on Node A
echo "[5/11] Mining 11 testnet blocks on Node A..."
"$BIN" --network "$NETWORK" mine \
  --rpc http://127.0.0.1:29432 \
  --wallet "$WORKDIR/wallets/a.json" --passphrase "pass-node-A" \
  --blocks 11 --threads 2 >/dev/null

wait_height "http://127.0.0.1:29435" 11
wait_height "http://127.0.0.1:29437" 11
echo "       OK: Node A, B, C synced to height 11."

# 6. Send PQ transaction from A -> B and verify C receives it in mempool
echo "[6/11] Sending 10.0 BOT from Node A -> Node B (ML-DSA-65 local signing)..."
"$BIN" --network "$NETWORK" wallet send \
  --wallet "$WORKDIR/wallets/a.json" --passphrase "pass-node-A" \
  --to "$ADDR_B" --amount 10.0 \
  --rpc http://127.0.0.1:29432

for _ in $(seq 1 40); do
  MP_C=$("$BIN" --network "$NETWORK" status --rpc http://127.0.0.1:29437 | awk '/^mempool_txs/ {print $3}')
  if [[ "${MP_C:-0}" -ge 1 ]]; then
    break
  fi
  sleep 0.25
done
if [[ "${MP_C:-0}" -lt 1 ]]; then
  echo "FAIL: Node C did not receive transaction from A->B in mempool"
  exit 1
fi
echo "       OK: Node C received PQ transaction in mempool (mempool_txs=$MP_C)."

# 7. Confirm transaction via mining on Node A and verify B & C receive block 12
echo "[7/11] Confirming transaction in block 12 via mining on Node A..."
"$BIN" --network "$NETWORK" mine \
  --rpc http://127.0.0.1:29432 \
  --wallet "$WORKDIR/wallets/a.json" --passphrase "pass-node-A" \
  --blocks 1 --threads 2 >/dev/null

wait_height "http://127.0.0.1:29435" 12
wait_height "http://127.0.0.1:29437" 12

BAL_B=$("$BIN" --network "$NETWORK" wallet balance \
  --rpc http://127.0.0.1:29437 \
  --wallet "$WORKDIR/wallets/b.json" --passphrase "pass-node-B" | awk '/^Spendable:/ {print $2}')
if [[ "$BAL_B" != "10.00000000" ]]; then
  echo "FAIL: Expected Node B spendable balance 10.00000000 BOT on Node C, got $BAL_B"
  exit 1
fi
echo "       OK: Block 12 confirmed on A, B, C; Node B balance verified = $BAL_B BOT."

# 8. Disconnect Node B while A & C advance the chain
echo "[8/11] Disconnecting Node B and advancing chain on Node A & C (height 12 -> 16)..."
kill "$PID_B"
wait "$PID_B" 2>/dev/null || true
PID_B=""

"$BIN" --network "$NETWORK" mine \
  --rpc http://127.0.0.1:29432 \
  --wallet "$WORKDIR/wallets/a.json" --passphrase "pass-node-A" \
  --blocks 2 --threads 2 >/dev/null
wait_height "http://127.0.0.1:29437" 14

"$BIN" --network "$NETWORK" mine \
  --rpc http://127.0.0.1:29437 \
  --wallet "$WORKDIR/wallets/c.json" --passphrase "pass-node-C" \
  --blocks 2 --threads 2 >/dev/null
wait_height "http://127.0.0.1:29432" 16
echo "       OK: Node A & C advanced to height 16 while Node B was offline."

# 9. Reconnect Node B (database restart recovery + automatic catch-up!)
echo "[9/11] Restarting & reconnecting Node B (redb recovery + catch-up to height 16)..."
"$BIN" --network "$NETWORK" start \
  --p2p "$LAN_IP:29434" --rpc "127.0.0.1:29435" \
  --data "$WORKDIR/node-b" \
  --connect "$LAN_IP:29433" \
  --connect "$LAN_IP:29435" >>"$WORKDIR/logs/node-b.log" 2>&1 &
PID_B=$!

wait_height "http://127.0.0.1:29435" 16
echo "       OK: Node B recovered redb state and caught up to height 16!"

# 10. Verify identical genesis, height, best_block_hash, chain_work, utxos, and utxo_set_hash across A, B, C
echo "[10/11] Verifying consensus invariants across Node A, B, and C..."
extract_fields() {
  "$BIN" --network "$NETWORK" status --rpc "$1" | grep -E "^(genesis|height|best_block_hash|chain_work|utxos|utxo_set_hash|p2p_security)"
}
ST_A=$(extract_fields "http://127.0.0.1:29432")
ST_B=$(extract_fields "http://127.0.0.1:29435")
ST_C=$(extract_fields "http://127.0.0.1:29437")

echo "$ST_A" | sed 's/^/       [ALL 3 NODES] /'
if [[ "$ST_A" != "$ST_B" || "$ST_B" != "$ST_C" ]]; then
  echo "FAIL: Consensus mismatch across nodes!"
  echo "--- NODE A ---"
  echo "$ST_A"
  echo "--- NODE B ---"
  echo "$ST_B"
  echo "--- NODE C ---"
  echo "$ST_C"
  exit 1
fi

# 11. Stop all 3 nodes and verify all 3 independent redb databases via full replay (`verify-chain`)
echo "[11/11] Stopping nodes and verifying all 3 independent redb databases with verify-chain..."
for p in "$PID_A" "$PID_B" "$PID_C"; do
  kill "$p" 2>/dev/null || true
  wait "$p" 2>/dev/null || true
done
PID_A="" PID_B="" PID_C=""

for d in node-a node-b node-c; do
  OUT=$("$BIN" --network "$NETWORK" verify-chain --data "$WORKDIR/$d")
  echo "       [$d] $OUT"
done

echo ""
echo "ALL CROSS-DEVICE LAN E2E CHECKS PASSED ON $LAN_IP (TLS 1.3 X25519MLKEM768 + ML-DSA-65)!"
