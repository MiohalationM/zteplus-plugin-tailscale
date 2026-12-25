#!/bin/sh
set -eu

SCRIPT_DIR="${0%/*}"
if [ "${SCRIPT_DIR}" = "$0" ]; then SCRIPT_DIR="."; fi
PKG_DIR="${RPKG_PKG_DIR:-$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)}"
RUNTIME_DIR="${RPKG_RUNTIME_DIR:-/tmp/zteplus-tailscale}"
DATA_DIR="${RPKG_DATA_DIR:-$PKG_DIR/data}"
LAN_IP="${RPKG_LAN_IP:-192.168.5.1}"
PORT="${RPKG_ADMIN_PORT:-9116}"
LISTEN="127.0.0.1:${PORT}"

mkdir -p "${RUNTIME_DIR}" "${DATA_DIR}"
export GOMEMLIMIT="${GOMEMLIMIT:-18MiB}" GOMAXPROCS="${GOMAXPROCS:-1}"

# Read optional package variant marker (data only, never sourced).
if [ -z "${TAILSCALE_VARIANT:-}" ] && [ -f "${PKG_DIR}/bin/variant" ]; then
  IFS= read -r pkg_var < "${PKG_DIR}/bin/variant" || pkg_var=""
  case "${pkg_var}" in
    slim|full) export TAILSCALE_VARIANT="${pkg_var}" ;;
  esac
fi

# Resolve tailscale-ui controller across shared runtimes before standalone fallback.
UI_KIND=""
UI_BIN=""
if [ -n "${RPKG_DEP_BIN:-}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has tailscale-ui >/dev/null 2>&1; then
  UI_KIND="dep"
  UI_BIN="$RPKG_DEP_BIN"
elif [ -n "${RPKG_BUILTIN_BOX:-}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has tailscale-ui >/dev/null 2>&1; then
  UI_KIND="builtin"
  UI_BIN="$RPKG_BUILTIN_BOX"
elif [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has tailscale-ui >/dev/null 2>&1; then
  UI_KIND="shared"
  UI_BIN="$RPKG_SHARED_BOX"
fi

if [ -z "${UI_KIND}" ] && [ ! -f "${PKG_DIR}/bin/bundle.tar.xz" ] && [ ! -f "${PKG_DIR}/bin/tailscale-ui.xz" ]; then
  echo "tailscale: shared runtime unavailable and package has no standalone tailscale-ui" >&2
  exit 1
fi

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
  if [ "$format" = bundle_ts ]; then
    ( "$@" "$src" 2>/dev/null && : > "$stage/.ok" ) |
      { tar -xf - -C "$stage" tailscaled 2>/dev/null && cat >/dev/null; } &&
      [ -f "$stage/.ok" ] && [ -s "$stage/tailscaled" ]
    return $?
  fi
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
  need_ui="$2"
  stamp="${RUNTIME_DIR}/bundle.stamp"
  want="$(calc_stamp "${src}")"
  cur=""
  if [ -f "${stamp}" ]; then
    IFS= read -r cur < "$stamp" || cur=""
  fi

  if [ -n "$want" ] && [ -x "${RUNTIME_DIR}/tailscaled" ] && [ "${cur}" = "${want}" ]; then
    if [ "$need_ui" = 0 ] || [ -x "${RUNTIME_DIR}/tailscale-ui" ]; then
      return 0
    fi
  fi

  stage="${RUNTIME_DIR}/.stage.$$"
  if [ "$need_ui" = 0 ]; then
    if decompress_xz bundle_ts; then
      chmod 0755 "${stage}/tailscaled"
      mv -f "${stage}/tailscaled" "${RUNTIME_DIR}/tailscaled"
      rm -rf "${stage}"
      printf '%s\n' "${want}" > "${stamp}.tmp.$$"
      mv -f "${stamp}.tmp.$$" "${stamp}"
      return 0
    fi
  fi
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
  if [ -n "${UI_KIND}" ]; then
    extract_bundle "${PKG_DIR}/bin/bundle.tar.xz" 0
  else
    extract_bundle "${PKG_DIR}/bin/bundle.tar.xz" 1
  fi
else
  if [ -z "${UI_KIND}" ]; then
    extract_xz_single "${PKG_DIR}/bin/tailscale-ui.xz" "${RUNTIME_DIR}/tailscale-ui"
  fi
  extract_xz_single "${PKG_DIR}/bin/tailscaled.xz" "${RUNTIME_DIR}/tailscaled"
fi

case "${UI_KIND}" in
  dep|shared)
    exec "${UI_BIN}" tailscale-ui \
      --listen "${LISTEN}" \
      --data-dir "${DATA_DIR}" \
      --runtime-dir "${RUNTIME_DIR}" \
      --lan-ip "${LAN_IP}" \
      --tailscaled-bin "${RUNTIME_DIR}/tailscaled"
    ;;
  builtin)
    exec "${UI_BIN}" --applet tailscale-ui \
      --listen "${LISTEN}" \
      --data-dir "${DATA_DIR}" \
      --runtime-dir "${RUNTIME_DIR}" \
      --lan-ip "${LAN_IP}" \
      --tailscaled-bin "${RUNTIME_DIR}/tailscaled"
    ;;
  *)
    exec "${RUNTIME_DIR}/tailscale-ui" \
      --listen "${LISTEN}" \
      --data-dir "${DATA_DIR}" \
      --runtime-dir "${RUNTIME_DIR}" \
      --lan-ip "${LAN_IP}" \
      --tailscaled-bin "${RUNTIME_DIR}/tailscaled"
    ;;
esac
