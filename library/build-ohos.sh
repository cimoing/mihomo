#!/bin/bash
# 交叉编译 HarmonyOS VPN 可用的 libflclash.so / libmihomo.so。
# 需要 OpenHarmony native SDK，以及支持 GOOS=openharmony 的 Go（例如 go1.27.5-ohos）。
# 该 Go 把运行时 TLS 编成 musl 能 dlopen 的通用动态模型；cgo 再加 -ftls-model=global-dynamic。
set -euo pipefail

root="$(cd "$(dirname "$0")" && pwd)"
cd "$root"

find_native_home() {
  if [[ -n "${OHOS_NATIVE_HOME:-}" && -d "$OHOS_NATIVE_HOME/llvm" ]]; then
    printf '%s\n' "$OHOS_NATIVE_HOME"
    return 0
  fi
  local roots=()
  [[ -n "${DEVECO_STUDIO_HOME:-}" ]] && roots+=("$DEVECO_STUDIO_HOME")
  [[ -n "${DEVECO_SDK_HOME:-}" ]] && roots+=("$DEVECO_SDK_HOME")
  roots+=(
    "/mnt/d/App/DevEco Studio"
    "/mnt/d/App/DevEco Studio/sdk"
    "D:/App/DevEco Studio"
    "D:/App/DevEco Studio/sdk"
  )
  local root candidate found
  for root in "${roots[@]}"; do
    [[ -d "$root" ]] || continue
    for candidate in \
      "$root/sdk/default/openharmony/native" \
      "$root/default/openharmony/native" \
      "$root/openharmony/native" \
      "$root/native"
    do
      if [[ -e "$candidate/llvm/bin/clang" || -e "$candidate/llvm/bin/clang.exe" ]]; then
        printf '%s\n' "$candidate"
        return 0
      fi
    done
    found="$(find "$root" -maxdepth 6 -type f \( -name clang -o -name clang.exe \) -path '*/native/llvm/bin/*' 2>/dev/null | head -n 1 || true)"
    if [[ -n "$found" ]]; then
      dirname "$(dirname "$(dirname "$found")")"
      return 0
    fi
  done
  return 1
}

OHOS_NATIVE_HOME="$(find_native_home)" || {
  echo "OpenHarmony native SDK not found. Set OHOS_NATIVE_HOME, or install DevEco at D:\\App\\DevEco Studio" >&2
  exit 1
}
echo "OHOS_NATIVE_HOME=$OHOS_NATIVE_HOME"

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
clang_bin=""
cxx_bin=""
ar_bin=""
for candidate in "$toolchain/bin/clang" "$toolchain/bin/clang.exe"; do
  if [[ -e "$candidate" ]]; then
    clang_bin="$candidate"
    break
  fi
done
for candidate in "$toolchain/bin/clang++" "$toolchain/bin/clang++.exe"; do
  if [[ -e "$candidate" ]]; then
    cxx_bin="$candidate"
    break
  fi
done
for candidate in "$toolchain/bin/llvm-ar" "$toolchain/bin/llvm-ar.exe"; do
  if [[ -e "$candidate" ]]; then
    ar_bin="$candidate"
    break
  fi
done
if [[ -z "$clang_bin" || -z "$cxx_bin" || -z "$ar_bin" ]]; then
  echo "clang, clang++ or llvm-ar not found under $toolchain" >&2
  exit 1
fi

export AR="${AR:-$ar_bin}"
export CGO_AR="$AR"
export GOARCH="$arch"
export CGO_ENABLED=1
export GOTOOLCHAIN="${GOTOOLCHAIN:-local}"
# 外部链接器按 CC 原样调用，参数按空白切开。DevEco 路径含空格时，
# 用无空格的包装脚本把 --target 和 --sysroot 固定进去。
wrapper_dir="${TMPDIR:-/tmp}/mihomo-ohos-cc-$$"
mkdir -p "$wrapper_dir"
write_wrapper() {
  local dest="$1" bin="$2"
  cat > "$dest" <<EOF
#!/bin/sh
exec $(printf '%q' "$bin") --target=${target}-linux-ohos --sysroot=$(printf '%q' "$sysroot") -D__MUSL__ "\$@"
EOF
  chmod +x "$dest"
}
write_wrapper "$wrapper_dir/clang" "$clang_bin"
write_wrapper "$wrapper_dir/clang++" "$cxx_bin"
export CC="$wrapper_dir/clang"
export CXX="$wrapper_dir/clang++"
export CGO_CFLAGS="-Wno-error -ftls-model=global-dynamic -D__MUSL__"
export CGO_LDFLAGS="-ftls-model=global-dynamic"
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
