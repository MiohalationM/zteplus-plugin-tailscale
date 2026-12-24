#!/bin/sh
set -eu

PORT="${RPKG_ADMIN_PORT:-9116}"
LISTEN="127.0.0.1:${PORT}"

if [ -n "${RPKG_DEP_BIN:-}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has tailscale-ui >/dev/null 2>&1; then
  exec "$RPKG_DEP_BIN" tailscale-ui --status --listen "${LISTEN}"
fi
if [ -n "${RPKG_BUILTIN_BOX:-}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has tailscale-ui >/dev/null 2>&1; then
  exec "$RPKG_BUILTIN_BOX" --applet tailscale-ui --status --listen "${LISTEN}"
fi
if [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has tailscale-ui >/dev/null 2>&1; then
  exec "$RPKG_SHARED_BOX" tailscale-ui --status --listen "${LISTEN}"
fi

BIN="${RPKG_RUNTIME_DIR:-/tmp/zteplus-tailscale}/tailscale-ui"
if [ ! -x "$BIN" ]; then
  echo "tailscale: 服务尚未运行，请先启动插件" >&2
  exit 1
fi
exec "$BIN" --status --listen "${LISTEN}"
