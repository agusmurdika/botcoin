#!/usr/bin/env bash
set -euo pipefail

# Launch 3 independent BotCoin testnet nodes locally with separate data directories and ports.
# Usage: ./scripts/run_3node_testnet.sh [testnet|regtest]

NETWORK="${1:-testnet}"
BASE_DIR="${BOTCOIN_TESTNET_DIR:-$(pwd)/testnet-3node}"
BIN="${BOTCOIN_BIN:-$(pwd)/target/release/botcoin-node}"

if [[ ! -x "$BIN" ]]; then
  echo "Building botcoin-node (release)..."
  cargo build --release --bin botcoin-node
fi

mkdir -p "$BASE_DIR/node1" "$BASE_DIR/node2" "$BASE_DIR/node3" "$BASE_DIR/logs"

cleanup() {
  echo ""
  echo "Stopping 3-node BotCoin $NETWORK cluster..."
  kill "${PID1:-}" "${PID2:-}" "${PID3:-}" 2>/dev/null || true
  wait "${PID1:-}" "${PID2:-}" "${PID3:-}" 2>/dev/null || true
}
trap cleanup INT TERM EXIT

echo "Starting Node 1 (P2P 127.0.0.1:29333, RPC 127.0.0.1:29332)..."
"$BIN" --network "$NETWORK" start \
  --p2p 127.0.0.1:29333 \
  --rpc 127.0.0.1:29332 \
  --data "$BASE_DIR/node1" \
  >"$BASE_DIR/logs/node1.log" 2>&1 &
PID1=$!

sleep 0.6

echo "Starting Node 2 (P2P 127.0.0.1:29334, RPC 127.0.0.1:29335 -> Node 1)..."
"$BIN" --network "$NETWORK" start \
  --p2p 127.0.0.1:29334 \
  --rpc 127.0.0.1:29335 \
  --data "$BASE_DIR/node2" \
  --connect 127.0.0.1:29333 \
  >"$BASE_DIR/logs/node2.log" 2>&1 &
PID2=$!

sleep 0.6

echo "Starting Node 3 (P2P 127.0.0.1:29336, RPC 127.0.0.1:29337 -> Node 2)..."
"$BIN" --network "$NETWORK" start \
  --p2p 127.0.0.1:29336 \
  --rpc 127.0.0.1:29337 \
  --data "$BASE_DIR/node3" \
  --connect 127.0.0.1:29334 \
  >"$BASE_DIR/logs/node3.log" 2>&1 &
PID3=$!

echo ""
echo "3-node BotCoin $NETWORK cluster running!"
echo "  Node 1 RPC: http://127.0.0.1:29332  (DB: $BASE_DIR/node1/chain.redb)"
echo "  Node 2 RPC: http://127.0.0.1:29335  (DB: $BASE_DIR/node2/chain.redb)"
echo "  Node 3 RPC: http://127.0.0.1:29337  (DB: $BASE_DIR/node3/chain.redb)"
echo "  Logs      : $BASE_DIR/logs/"
echo "Press Ctrl+C to stop all 3 nodes."

wait
