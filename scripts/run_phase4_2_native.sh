#!/usr/bin/env bash
set -euo pipefail

# Reproducible Phase 4.2 Native Rust Execution Runner
# Uses pinned toolchain nightly-2025-02-01 and target x86_64-unknown-none.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
MANIFEST="$ROOT/abanto-web-engine/Cargo.toml"

echo "=== Toolchain Verification ==="
rustc --version
cargo --version
rustup target list --installed

echo "=== 1. cargo check --workspace --target x86_64-unknown-none (pure no_std) ==="
cargo check --workspace --manifest-path "$MANIFEST" --target x86_64-unknown-none

if [ -e "$ROOT/abanto-kernel-v8.1/abanto-kernel-v8.0/crates/abanto-abi/Cargo.toml" ]; then
  echo "=== 2. cargo check with real abanto-kernel-v8-1 feature ==="
  cargo check --workspace --manifest-path "$MANIFEST" --target x86_64-unknown-none --features abanto-kernel-hal/abanto-kernel-v8-1
fi

echo "=== 3. cargo test --workspace --lib (native host test runner) ==="
cargo test --workspace --manifest-path "$MANIFEST" --lib

echo "=== 4. QEMU integration note ==="
if command -v qemu-system-x86_64 >/dev/null 2>&1; then
  echo "QEMU available, but no bootable web-engine integration image target exists yet."
else
  echo "QEMU not installed (NOT_TESTED)."
fi
