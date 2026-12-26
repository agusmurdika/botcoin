#!/usr/bin/env bash
set -euo pipefail

# Cross-compile release `botcoin-node` for Android ARM64 (aarch64-linux-android, API 24+, Termux)
# keeping all Post-Quantum features (ML-DSA-65, ML-KEM-768, TLS 1.3 X25519MLKEM768 via aws-lc-rs,
# redb, Tokio, P2P, Wallet, SHA-256d mining).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NDK_ROOT="${ANDROID_NDK_ROOT:-${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/android-ndk-r27c}}"
API_LEVEL="${ANDROID_API_LEVEL:-24}"
TARGET="aarch64-linux-android"
TOOLCHAIN="$NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64"
DIST_DIR="$ROOT_DIR/dist/android-aarch64"

if [[ ! -x "$TOOLCHAIN/bin/${TARGET}${API_LEVEL}-clang" ]]; then
  echo "ERROR: Android NDK clang not found at $TOOLCHAIN/bin/${TARGET}${API_LEVEL}-clang"
  echo "Set ANDROID_NDK_ROOT to your Android NDK installation directory."
  exit 1
fi

export ANDROID_NDK_ROOT="$NDK_ROOT"
export ANDROID_NDK_HOME="$NDK_ROOT"
export ANDROID_NDK="$NDK_ROOT"
export PATH="$TOOLCHAIN/bin:$PATH"

export CC_aarch64_linux_android="$TOOLCHAIN/bin/${TARGET}${API_LEVEL}-clang"
export CXX_aarch64_linux_android="$TOOLCHAIN/bin/${TARGET}${API_LEVEL}-clang++"
export AR_aarch64_linux_android="$TOOLCHAIN/bin/llvm-ar"
export RANLIB_aarch64_linux_android="$TOOLCHAIN/bin/llvm-ranlib"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/bin/${TARGET}${API_LEVEL}-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$TOOLCHAIN/bin/llvm-ar"
export CMAKE_TOOLCHAIN_FILE_aarch64_linux_android="$NDK_ROOT/build/cmake/android.toolchain.cmake"
export ANDROID_ABI="arm64-v8a"
export ANDROID_PLATFORM="android-${API_LEVEL}"

echo "[build] Target    : $TARGET (Android API $API_LEVEL / arm64-v8a)"
echo "[build] NDK       : $NDK_ROOT"
echo "[build] Compiler  : $CC_aarch64_linux_android"

cd "$ROOT_DIR"
cargo build --release --target "$TARGET" --bin botcoin-node

BIN_SRC="$ROOT_DIR/target/$TARGET/release/botcoin-node"
mkdir -p "$DIST_DIR"
cp "$BIN_SRC" "$DIST_DIR/botcoin-node"
"$TOOLCHAIN/bin/llvm-strip" --strip-debug "$DIST_DIR/botcoin-node" || true
chmod 0755 "$DIST_DIR/botcoin-node"

(
  cd "$DIST_DIR"
  sha256sum botcoin-node > SHA256SUMS
)

echo ""
echo "[verify] File info:"
file "$DIST_DIR/botcoin-node"
echo ""
echo "[verify] ELF header (readelf -h):"
readelf -h "$DIST_DIR/botcoin-node"
echo ""
echo "[verify] Dynamic dependencies (readelf -d | grep NEEDED):"
readelf -d "$DIST_DIR/botcoin-node" | grep -E "NEEDED|INTERP|FLAGS" || true
echo ""
echo "[verify] Program interpreter (readelf -l | grep interpreter):"
readelf -l "$DIST_DIR/botcoin-node" | grep -E "interpreter|LOAD" | head -n 10 || true
echo ""
echo "[verify] SHA256SUMS:"
cat "$DIST_DIR/SHA256SUMS"
echo ""
echo "[verify] Binary size:"
ls -lh "$DIST_DIR/botcoin-node"
