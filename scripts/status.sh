#!/bin/sh
set -eu

BIN="${RPKG_RUNTIME_DIR:-/tmp/zteplus-tailscale}/tailscale-ui"
if [ ! -x "$BIN" ]; then
  echo "tailscale: 服务尚未运行，请先启动插件" >&2
  exit 1
fi
exec "$BIN" --status --listen 127.0.0.1:9116
