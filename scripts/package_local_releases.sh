#!/usr/bin/env bash
set -euo pipefail

# Package locally built and verified Linux x86_64 and Android ARM64 binaries into dist/
# with unified SHA256SUMS ready for GitHub Release upload.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="v0.3.0"
LINUX_DIST="$ROOT_DIR/dist/linux-x86_64"
ANDROID_DIST="$ROOT_DIR/dist/android-aarch64"

cd "$ROOT_DIR"

if [[ ! -x "$ROOT_DIR/target/release/botcoin-node" ]]; then
  echo "[linux] Building release botcoin-node (x86_64-unknown-linux-gnu)..."
  cargo build --release --locked --bin botcoin-node
fi

mkdir -p "$LINUX_DIST"
STAGE="$(mktemp -d /tmp/botcoin-pkg-linux-XXXXXX)"
trap 'rm -rf "$STAGE"' EXIT

cp "$ROOT_DIR/target/release/botcoin-node" "$STAGE/botcoin-node"
strip --strip-debug "$STAGE/botcoin-node" || true
chmod 0755 "$STAGE/botcoin-node"
cp README.md LICENSE SECURITY.md "$STAGE/"

echo "[linux] Verifying binary:"
file "$STAGE/botcoin-node"
readelf -d "$STAGE/botcoin-node" | grep NEEDED || true
"$STAGE/botcoin-node" --version

LINUX_TAR="botcoin-${VERSION}-x86_64-unknown-linux-gnu.tar.gz"
tar -C "$STAGE" -czf "$LINUX_DIST/$LINUX_TAR" .
(cd "$LINUX_DIST" && sha256sum "$LINUX_TAR" > SHA256SUMS)

if [[ -x "$ANDROID_DIST/botcoin-node" ]]; then
  ANDROID_TAR="botcoin-${VERSION}-aarch64-linux-android-termux.tar.gz"
  tar -C "$ANDROID_DIST" -czf "$ANDROID_DIST/$ANDROID_TAR" botcoin-node INSTALL-TERMUX.md SHA256SUMS
fi

# Generate unified dist/SHA256SUMS
(
  cd "$ROOT_DIR/dist"
  : > SHA256SUMS
  sha256sum "linux-x86_64/$LINUX_TAR" >> SHA256SUMS
  if [[ -f "android-aarch64/botcoin-node" ]]; then
    sha256sum "android-aarch64/botcoin-node" >> SHA256SUMS
  fi
  if [[ -f "android-aarch64/botcoin-${VERSION}-aarch64-linux-android-termux.tar.gz" ]]; then
    sha256sum "android-aarch64/botcoin-${VERSION}-aarch64-linux-android-termux.tar.gz" >> SHA256SUMS
  fi
)

echo ""
echo "=== dist/SHA256SUMS ==="
cat "$ROOT_DIR/dist/SHA256SUMS"
ls -lh "$LINUX_DIST/$LINUX_TAR" "$ANDROID_DIST/botcoin-node" "$ANDROID_DIST/botcoin-${VERSION}-aarch64-linux-android-termux.tar.gz"
