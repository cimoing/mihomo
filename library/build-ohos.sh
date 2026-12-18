#!/bin/bash
# 交叉编译 HarmonyOS VPN 可用的 libflclash.so / libmihomo.so。
# 需要 OpenHarmony NDK，以及能把 c-shared 链到 OHOS musl 的 Go。
# ClashBox 使用自带 -tlsmodegd 的 go-ohos；这里用 -ftls-model=global-dynamic 达到同样效果。
set -euo pipefail

root="$(cd "$(dirname "$0")" && pwd)"
cd "$root"

: "${OHOS_NATIVE_HOME:?set OHOS_NATIVE_HOME to the OpenHarmony native SDK}"

arch="${OHOS_ARCH:-arm64}"
case "$arch" in
  arm64)
    target="aarch64"
    outdir="arm64-v8a"
    ;;
  amd64)
    target="x86_64"
    outdir="x86_64"
    ;;
  *)
    echo "OHOS_ARCH must be arm64 or amd64" >&2
    exit 1
    ;;
esac

toolchain="$OHOS_NATIVE_HOME/llvm"
sysroot="$OHOS_NATIVE_HOME/sysroot"
if [[ ! -x "$toolchain/bin/clang" ]]; then
  echo "clang not found under $toolchain" >&2
  exit 1
fi

export CC="$toolchain/bin/clang"
export CXX="$toolchain/bin/clang++"
export AR="${AR:-$toolchain/bin/llvm-ar}"
export CGO_AR="$AR"
export GOOS=linux
export GOARCH="$arch"
export CGO_ENABLED=1
base_flags="-Wno-error --sysroot=$sysroot -ftls-model=global-dynamic"
export CGO_CFLAGS="-Wno-error --target=${target}-linux-ohos $base_flags"
export CGO_LDFLAGS="--sysroot=$sysroot --target=${target}-linux-ohos -ftls-model=global-dynamic"

patch_gvisor() {
  local module="github.com/metacubex/gvisor"
  local version dir source patched
  version="$(go list -m -f '{{.Version}}' "$module" 2>/dev/null || true)"
  if [[ -z "$version" ]]; then
    echo "gvisor module not in the build list, skip Fstat patch" >&2
    return
  fi
  dir="$(go env GOMODCACHE)/${module}@${version}"
  source="$dir/pkg/tcpip/link/fdbased/endpoint.go"
  if [[ ! -f "$source" ]]; then
    echo "isSocketFD source not found, skip Fstat patch" >&2
    return
  fi
  patched="${TMPDIR:-/tmp}/mihomo-gvisor-ohos"
  rm -rf "$patched"
  mkdir -p "$(dirname "$patched")"
  cp -a "$dir" "$patched"
  chmod -R u+w "$patched"
  python3 - "$patched/pkg/tcpip/link/fdbased/endpoint.go" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text()
needle = "func isSocketFD(fd int) (bool, error) {"
start = text.find(needle)
if start < 0:
    print("isSocketFD not found, skip", file=sys.stderr)
    sys.exit(0)
end = text.find("\n}\n", start)
if end < 0:
    print("isSocketFD block not found, skip", file=sys.stderr)
    sys.exit(0)
replacement = """func isSocketFD(fd int) (bool, error) {
	// HarmonyOS VPN fd rejects Fstat. readv/writev still work, so skip the socket fast path.
	return false, nil
}
"""
path.write_text(text[:start] + replacement + text[end+3:])
print("patched gvisor isSocketFD")
PY
  go mod edit -replace="${module}=${patched}"
}

restore_mod() {
  if [[ -f go.mod.bak ]]; then
    mv go.mod.bak go.mod
  fi
  if [[ -f go.sum.bak ]]; then
    mv go.sum.bak go.sum
  fi
}

mkdir -p "dist/$outdir"
cp go.mod go.mod.bak
if [[ -f go.sum ]]; then
  cp go.sum go.sum.bak
fi
trap restore_mod EXIT
patch_gvisor

go build -buildmode=c-shared -tags "ohos with_gvisor" -trimpath -buildvcs=false \
  -o "dist/$outdir/libmihomo.so" .

cp -f "dist/$outdir/libmihomo.so" "dist/$outdir/libflclash.so"
echo "built dist/$outdir/libmihomo.so and libflclash.so"
