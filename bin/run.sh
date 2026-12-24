#!/bin/sh
set -eu

SCRIPT_DIR="${0%/*}"
if [ "${SCRIPT_DIR}" = "$0" ]; then SCRIPT_DIR="."; fi
PKG_DIR="${RPKG_PKG_DIR:-$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)}"
RUNTIME_DIR="${RPKG_RUNTIME_DIR:-/tmp/zteplus-tailscale}"
DATA_DIR="${RPKG_DATA_DIR:-$PKG_DIR/data}"
LAN_IP="${RPKG_LAN_IP:-192.168.5.1}"

mkdir -p "${RUNTIME_DIR}" "${DATA_DIR}"

# Without a working checksum applet always unpack the current payload.
calc_stamp() {
  for sum in sha256sum cksum md5sum; do
    if line="$("$sum" < "$1" 2>/dev/null)" && [ -n "$line" ]; then
      printf '%s\n' "${line%% *}"
      return 0
    fi
  done
}

try_xz() {
  if [ "$format" = single ]; then
    "$@" "$src" > "$tmp" 2>/dev/null && [ -s "$tmp" ]
    return $?
  fi

  # Stream the bundle to avoid a second full copy in RAM. Record producer
  # success separately because POSIX pipelines report only the last status.
  command -v "$1" >/dev/null 2>&1 || return 1
  rm -rf "$stage" && mkdir -p "$stage" || return 1
  ( "$@" "$src" 2>/dev/null && : > "$stage/.ok" ) |
    { tar -xf - -C "$stage" 2>/dev/null && cat >/dev/null; } &&
    [ -f "$stage/.ok" ] && [ -s "$stage/tailscale-ui" ] && [ -s "$stage/tailscaled" ]
}

decompress_xz() {
  format="$1"
  try_xz xzcat || try_xz xz -dc || try_xz unxz -c ||
    try_xz busybox xzcat || try_xz /lxc/lxclower/bin/busybox xzcat ||
    try_xz /bin/busybox xzcat
}

extract_xz_single() {
  src="$1"
  dst="$2"
  stamp="${dst}.stamp"

  if [ ! -f "${src}" ]; then
    echo "tailscale: missing compressed binary ${src}" >&2
    exit 1
  fi

  want="$(calc_stamp "${src}")"
  cur=""
  if [ -f "${stamp}" ]; then
    IFS= read -r cur < "$stamp" || cur=""
  fi

  if [ -n "$want" ] && [ -s "$dst" ] && [ -x "${dst}" ] && [ "${cur}" = "${want}" ]; then
    return 0
  fi

  tmp="${dst}.tmp.$$"
  rm -f "${tmp}"
  if ! decompress_xz single; then
    rm -f "$tmp"
    echo "tailscale: unable to decompress ${src}" >&2
    exit 1
  fi
  chmod 0755 "${tmp}"
  mv -f "${tmp}" "${dst}"
  printf '%s\n' "${want}" > "${stamp}.tmp.$$"
  mv -f "${stamp}.tmp.$$" "${stamp}"
}

extract_bundle() {
  src="$1"
  stamp="${RUNTIME_DIR}/bundle.stamp"
  want="$(calc_stamp "${src}")"
  cur=""
  if [ -f "${stamp}" ]; then
    IFS= read -r cur < "$stamp" || cur=""
  fi

  if [ -n "$want" ] && [ -x "${RUNTIME_DIR}/tailscale-ui" ] && [ -x "${RUNTIME_DIR}/tailscaled" ] && [ "${cur}" = "${want}" ]; then
    return 0
  fi

  stage="${RUNTIME_DIR}/.stage.$$"
  if ! decompress_xz bundle; then
    rm -rf "$stage"
    echo "tailscale: unable to unpack bundle ${src}" >&2
    exit 1
  fi
  chmod 0755 "${stage}/tailscale-ui" "${stage}/tailscaled"
  mv -f "${stage}/tailscale-ui" "${RUNTIME_DIR}/tailscale-ui"
  mv -f "${stage}/tailscaled" "${RUNTIME_DIR}/tailscaled"
  rm -rf "${stage}"
  printf '%s\n' "${want}" > "${stamp}.tmp.$$"
  mv -f "${stamp}.tmp.$$" "${stamp}"
}

if [ -f "${PKG_DIR}/bin/bundle.tar.xz" ]; then
  extract_bundle "${PKG_DIR}/bin/bundle.tar.xz"
else
  extract_xz_single "${PKG_DIR}/bin/tailscale-ui.xz" "${RUNTIME_DIR}/tailscale-ui"
  extract_xz_single "${PKG_DIR}/bin/tailscaled.xz" "${RUNTIME_DIR}/tailscaled"
fi

exec "${RUNTIME_DIR}/tailscale-ui" \
  --listen 127.0.0.1:9116 \
  --data-dir "${DATA_DIR}" \
  --runtime-dir "${RUNTIME_DIR}" \
  --lan-ip "${LAN_IP}" \
  --tailscaled-bin "${RUNTIME_DIR}/tailscaled"
