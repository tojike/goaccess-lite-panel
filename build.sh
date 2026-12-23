#!/usr/bin/env bash
set -euo pipefail

VERSION="${VERSION:-1.0.0}"
OUT_DIR="${OUT_DIR:-dist}"
mkdir -p "$OUT_DIR"

build_target() {
  local arch="$1"
  local out="${OUT_DIR}/galp-linux-${arch}"
  echo "Building ${out} (CGO_ENABLED=0, static binary)..."
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o "$out" .
  ls -lh "$out"
}

build_target amd64
build_target arm64

echo "Done. Upload the binary to CentOS 7+ / Ubuntu 22+ / Debian 12+ and run:"
echo "  chmod +x galp && sudo ./galp install-service"
