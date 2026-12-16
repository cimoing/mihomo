#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

cargo test
cargo build -p mihomo-ffi

cc -I "$ROOT/../include" "$ROOT/tests/abi_smoke.c" \
  -L "$ROOT/target/debug" -lmihomo_harmony -Wl,-rpath,"$ROOT/target/debug" \
  -o /tmp/mihomo-abi-smoke
/tmp/mihomo-abi-smoke

nm -D "$ROOT/target/debug/libmihomo_harmony.so" | grep -E "mihomo_(init|load_config|start|start_tun|protect|version|last_error|string_free)" >/dev/null || \
nm -D "$ROOT/target/debug/libmihomo_harmony.so" | grep "mihomo_init"

echo "linux checks finished"
