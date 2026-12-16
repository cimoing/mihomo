#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="aarch64-unknown-linux-ohos"
SO="$ROOT/target/$TARGET/release/libmihomo_harmony.so"

if ! command -v cargo-ohos >/dev/null 2>&1; then
  echo "cargo-ohos is required: cargo install --locked cargo-ohos" >&2
  exit 1
fi

if [[ -z "${OHOS_SDK_NATIVE:-}" ]]; then
  clang="$(find "${CARGO_OHOS_SDK_CACHE:-$HOME/.cache/cargo-ohos/ohos-sdk}" \
    -path "*/native/llvm/bin/aarch64-unknown-linux-ohos-clang" 2>/dev/null | sort | tail -n 1 || true)"
  if [[ -z "$clang" ]]; then
    echo "set OHOS_SDK_NATIVE to the OpenHarmony native SDK, or run: cargo ohos init sdk --version=7.0 --components native" >&2
    exit 1
  fi
  OHOS_SDK_NATIVE="$(cd "$(dirname "$clang")/../.." && pwd)"
fi
export OHOS_SDK_NATIVE

rustup target add "$TARGET" >/dev/null
cd "$ROOT"
cargo ohos build -p mihomo-ffi -t aarch64 --release

file "$SO" | grep -q "ARM aarch64" || {
  echo "built library is not an aarch64 ELF: $SO" >&2
  exit 1
}
nm -D --defined-only "$SO" | grep -q " mihomo_start_tun$" || {
  echo "missing C ABI export mihomo_start_tun" >&2
  exit 1
}
echo "ohos library: $SO"
