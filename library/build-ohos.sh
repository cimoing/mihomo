#!/bin/bash
# 交叉编译 HarmonyOS VPN 可用的 libflclash.so / libmihomo.so。
# 需要 OpenHarmony native SDK，以及支持 GOOS=openharmony 的 Go（例如 go1.27.5-ohos）。
# 该 Go 把运行时 TLS 编成 musl 能 dlopen 的通用动态模型；cgo 再加 -ftls-model=global-dynamic。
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

export AR="${AR:-$toolchain/bin/llvm-ar}"
export CGO_AR="$AR"
export GOARCH="$arch"
export CGO_ENABLED=1
export GOTOOLCHAIN="${GOTOOLCHAIN:-local}"
# 外部链接器按 CC 原样调用。目标三元组和 sysroot 必须写在 CC 里，
# 否则 Go 运行时会按宿主 linux/glibc 去链，产物无法被鸿蒙 musl dlopen。
target_flags="--target=${target}-linux-ohos --sysroot=${sysroot} -D__MUSL__"
export CC="$toolchain/bin/clang $target_flags"
export CXX="$toolchain/bin/clang++ $target_flags"
export CGO_CFLAGS="-Wno-error -ftls-model=global-dynamic $target_flags"
export CGO_LDFLAGS="-ftls-model=global-dynamic $target_flags"
if go tool dist list | grep -q '^openharmony/'; then
  export GOOS=openharmony
else
  echo "current go has no GOOS=openharmony; TLS model will not match HarmonyOS musl" >&2
  echo "use a toolchain such as go1.27.5-ohos and put its bin on PATH" >&2
  export GOOS=linux
fi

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
needles = (
    "func IsSocketFD(fd int) (bool, error) {",
    "func isSocketFD(fd int) (bool, error) {",
)
start = -1
needle = ""
for item in needles:
    start = text.find(item)
    if start >= 0:
        needle = item
        break
if start < 0:
    print("IsSocketFD not found, skip", file=sys.stderr)
    sys.exit(0)
end = text.find("\n}\n", start)
if end < 0:
    print("IsSocketFD block not found, skip", file=sys.stderr)
    sys.exit(0)
name = needle.split("(")[0].removeprefix("func ").strip()
replacement = f"""func {name}(fd int) (bool, error) {{
	// HarmonyOS VPN fd rejects Fstat. readv/writev still work, so skip the socket fast path.
	return false, nil
}}
"""
path.write_text(text[:start] + replacement + text[end+3:])
print(f"patched gvisor {name}")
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
