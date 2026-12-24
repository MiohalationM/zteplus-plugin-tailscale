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
  node --check "${PLUGIN_DIR}/applet/web/app.js"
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
PKG_SHARED_A="${SCRATCH}/tailscale-slim-shared-a.rpkg"
PKG_SHARED_B="${SCRATCH}/tailscale-slim-shared-b.rpkg"
bash "${PLUGIN_DIR}/pack.sh" --variant slim-shared "${PKG_SHARED_A}" "${SCRATCH}/tailscaled-stub"
bash "${PLUGIN_DIR}/pack.sh" --variant slim-shared "${PKG_SHARED_B}" "${SCRATCH}/tailscaled-stub"
cmp "${PKG_SHARED_A}" "${PKG_SHARED_B}"
if tar -tf "${PKG_SHARED_A}" | grep -qE 'bundle\.tar\.xz|tailscale-ui\.xz'; then
  echo "slim-shared package must omit tailscale-ui and bundle.tar.xz" >&2
  exit 1
fi
tar -tf "${PKG_SHARED_A}" | grep -q '^bin/tailscaled\.xz$'
tar -tf "${PKG_SHARED_A}" | grep -q '^bin/variant$'

# Verify tri-mode tailscale-ui dispatch in bin/run.sh without mutating host state.
mkdir -p "${SCRATCH}/fake-pkg/bin" "${SCRATCH}/fake-run" "${SCRATCH}/fake-data"
printf 'slim\n' > "${SCRATCH}/fake-pkg/bin/variant"
printf '#!/bin/sh\nexit 0\n' > "${SCRATCH}/fake-ts"
xz -c "${SCRATCH}/fake-ts" > "${SCRATCH}/fake-pkg/bin/tailscaled.xz"
make_box() {
  local path="$1" tag="$2"
  cat >"${path}" <<SH
#!/bin/sh
if [ "\${1:-}" = "--has" ] && [ "\${2:-}" = "tailscale-ui" ]; then exit 0; fi
if [ "\${1:-}" = "--applet" ] && [ "\${2:-}" = "--has" ] && [ "\${3:-}" = "tailscale-ui" ]; then exit 0; fi
printf '%s:%s:%s\n' "$tag" "\${TAILSCALE_VARIANT:-}" "\$*" >"${SCRATCH}/dispatch.out"
SH
  chmod 755 "${path}"
}
make_box "${SCRATCH}/dep-box" dep
make_box "${SCRATCH}/builtin-box" builtin
make_box "${SCRATCH}/shared-box" shared
RPKG_PKG_DIR="${SCRATCH}/fake-pkg" RPKG_RUNTIME_DIR="${SCRATCH}/fake-run" RPKG_DATA_DIR="${SCRATCH}/fake-data" \
  RPKG_ADMIN_PORT=19116 RPKG_DEP_BIN="${SCRATCH}/dep-box" RPKG_BUILTIN_BOX="${SCRATCH}/builtin-box" RPKG_SHARED_BOX="${SCRATCH}/shared-box" \
  sh "${PLUGIN_DIR}/bin/run.sh"
grep -q '^dep:slim:tailscale-ui --listen 127.0.0.1:19116 ' "${SCRATCH}/dispatch.out"
RPKG_PKG_DIR="${SCRATCH}/fake-pkg" RPKG_RUNTIME_DIR="${SCRATCH}/fake-run" RPKG_DATA_DIR="${SCRATCH}/fake-data" \
  RPKG_ADMIN_PORT=19116 RPKG_BUILTIN_BOX="${SCRATCH}/builtin-box" RPKG_SHARED_BOX="${SCRATCH}/shared-box" \
  sh "${PLUGIN_DIR}/bin/run.sh"
grep -q '^builtin:slim:--applet tailscale-ui --listen 127.0.0.1:19116 ' "${SCRATCH}/dispatch.out"
RPKG_PKG_DIR="${SCRATCH}/fake-pkg" RPKG_RUNTIME_DIR="${SCRATCH}/fake-run" RPKG_DATA_DIR="${SCRATCH}/fake-data" \
  RPKG_ADMIN_PORT=19116 RPKG_SHARED_BOX="${SCRATCH}/shared-box" \
  sh "${PLUGIN_DIR}/bin/run.sh"
grep -q '^shared:slim:tailscale-ui --listen 127.0.0.1:19116 ' "${SCRATCH}/dispatch.out"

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
