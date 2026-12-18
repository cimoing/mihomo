#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "$0")" && pwd)"
cd "$root"

export CGO_ENABLED=1
mkdir -p dist

go build -buildmode=c-shared -tags with_gvisor -trimpath -buildvcs=false \
  -o dist/libmihomo.so .

echo "built $root/dist/libmihomo.so"
