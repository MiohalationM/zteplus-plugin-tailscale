#!/usr/bin/env bash
# 100% offline verification: shell/JS syntax, Go race tests, stub ARM64 double-pack reproducibility, and dual verification.
set -euo pipefail
umask 077

export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOTELEMETRY=off

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "${SCRATCH}"' EXIT

echo "[1/4] Checking POSIX shell and JS syntax..."
for script in "${PLUGIN_DIR}/bin/run.sh" "${PLUGIN_DIR}"/scripts/*.sh; do
  sh -n "${script}"
done
for script in "${PLUGIN_DIR}/pack.sh" "${PLUGIN_DIR}/verify.sh"; do
  bash -n "${script}"
done
if command -v node >/dev/null 2>&1; then
  node --check "${PLUGIN_DIR}/cmd/tailscale-ui/web/app.js"
fi

echo "[2/4] Running offline Go checks and -race tests..."
(
  cd "${PLUGIN_DIR}"
  test -z "$(gofmt -l .)"
  go vet ./...
  CGO_ENABLED=1 go test -race -count=1 ./...
)

echo "[3/4] Building offline ARM64 stub tailscaled and packing twice..."
cat > "${SCRATCH}/stub.go" <<'GO'
package main
func main() {}
GO
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
  -ldflags="-s -w" -o "${SCRATCH}/tailscaled-stub" "${SCRATCH}/stub.go"

PKG_A="${SCRATCH}/tailscale-a.rpkg"
PKG_B="${SCRATCH}/tailscale-b.rpkg"
bash "${PLUGIN_DIR}/pack.sh" --variant full "${PKG_A}" "${SCRATCH}/tailscaled-stub"
bash "${PLUGIN_DIR}/pack.sh" --variant full "${PKG_B}" "${SCRATCH}/tailscaled-stub"
cmp "${PKG_A}" "${PKG_B}"
PKG_SLIM="${SCRATCH}/tailscale-slim.rpkg"
bash "${PLUGIN_DIR}/pack.sh" --variant slim "${PKG_SLIM}" "${SCRATCH}/tailscaled-stub"
if cmp -s "${PKG_A}" "${PKG_SLIM}"; then
  echo "full and slim controllers must differ for identical daemon inputs" >&2
  exit 1
fi

echo "[4/4] Reproducible check passed."
PYTHON="$(command -v python3)"
"${PYTHON}" -I -B -S - "${PKG_A}" <<'PY'
import hashlib
from pathlib import Path
import sys

p = Path(sys.argv[1])
raw = p.read_bytes()
print(f"Verified deterministic tailscale.rpkg (stub): {len(raw)} bytes, SHA-256 {hashlib.sha256(raw).hexdigest()}")
PY
