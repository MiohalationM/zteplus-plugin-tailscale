#!/bin/sh
# Shared by the independently packaged WireGuard and Tailscale hooks.
set -eu
umask 077
LAN_BR="${RPKG_LAN_BRIDGE:-br0}"
# Reject special sysctl directories as well as invalid interface names.
case "$LAN_BR" in
  .|..|all|default|-*|*[!a-zA-Z0-9_.-]*|????????????????*)
    echo "invalid RPKG_LAN_BRIDGE" >&2
    exit 1
    ;;
esac
dir="/tmp/zteplus-${LAN_BR}-fwd.d"
orig="/tmp/zteplus-${LAN_BR}-fwd.orig"
lock="/tmp/zteplus-${LAN_BR}-fwd.lock"
fwd="/proc/sys/net/ipv4/conf/${LAN_BR}/forwarding"

case "${1:-}" in
  wireguard|tailscale) ;;
  *) echo "br0_fwd: invalid owner '${1:-}'" >&2; exit 1 ;;
esac

# Serialize snapshot, marker changes, and restore across both plugins.
tries=0
until mkdir "$lock" 2>/dev/null; do
  tries=$((tries + 1))
  if [ "$tries" -gt 3 ]; then
    echo "br0_fwd: lock busy ($lock)" >&2
    exit 1
  fi
  sleep 1
done
trap 'rmdir "$lock" 2>/dev/null || true' EXIT
trap 'exit 1' HUP INT TERM

if [ -L "$dir" ] || [ -L "$orig" ]; then
  echo "br0_fwd: refusing symlink state path" >&2
  exit 1
fi

case "${2:-}" in
  up)
    if [ ! -r "$fwd" ] || [ ! -w "$fwd" ]; then
      exit 0
    fi
    mkdir -p "$dir"
    if [ ! -f "$orig" ]; then
      value="$(cat "$fwd" 2>/dev/null || true)"
      case "$value" in
        0|1) printf '%s\n' "$value" > "$orig" ;;
        *) echo "br0_fwd: unexpected ${LAN_BR}/forwarding value '$value'" >&2; exit 1 ;;
      esac
    fi
    : > "$dir/$1"
    echo 1 > "$fwd"
    ;;
  down)
    rm -f "$dir/$1"
    # rmdir succeeds only for the last owner. Keep orig if restoration fails.
    if [ -d "$dir" ]; then
      if ! rmdir "$dir" 2>/dev/null; then
        exit 0
      fi
    fi
    if [ -f "$orig" ]; then
      value="$(cat "$orig" 2>/dev/null || true)"
      case "$value" in
        0|1) echo "$value" > "$fwd" ;;
        *) echo "br0_fwd: unexpected saved orig value '$value'" >&2; exit 1 ;;
      esac
      rm -f "$orig"
    fi
    ;;
  *)
    echo "br0_fwd: invalid action '${2:-}'" >&2
    exit 1
    ;;
esac
