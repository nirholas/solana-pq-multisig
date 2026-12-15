#!/usr/bin/env bash
# Build the on-chain program with Solana platform-tools, without cargo-build-sbf
# (Agave 4.x release archives no longer ship it).
#
#   scripts/build-sbf.sh            # -> target/deploy/pq_multisig.so
#
# Downloads platform-tools into $PLATFORM_TOOLS (default
# ~/.cache/solana/<version>/platform-tools) if it isn't there yet.
set -euo pipefail

VERSION="${PLATFORM_TOOLS_VERSION:-v1.58}"
PT="${PLATFORM_TOOLS:-$HOME/.cache/solana/$VERSION/platform-tools}"
ARCH="${SBF_TARGET:-sbpf-solana-solana}" # SBPF v0, what clusters accept by default
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"

if [ ! -x "$PT/rust/bin/rustc" ]; then
  echo "downloading platform-tools $VERSION to $PT" >&2
  mkdir -p "$PT"
  curl -sSfL "https://github.com/anza-xyz/platform-tools/releases/download/$VERSION/platform-tools-linux-x86_64.tar.bz2" |
    tar xj -C "$PT"
fi

cd "$ROOT"
PATH="$PT/rust/bin:$PATH" RUSTUP_TOOLCHAIN= \
  cargo build --release --target "$ARCH" -p pq-multisig
mkdir -p "$ROOT/target/deploy"
cp "$TARGET_DIR/$ARCH/release/pq_multisig.so" "$ROOT/target/deploy/pq_multisig.so"
ls -l "$ROOT/target/deploy/pq_multisig.so"
