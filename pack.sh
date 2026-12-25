#!/usr/bin/env bash
# Deterministically builds, packs, and dual-verifies the official tailscale .rpkg plugin.
# Supports two distribution variants so ZTEPlus Market Auto-Dispatch can match each router:
#   - full: official prebuilt tailscaled (~17-18 MiB .rpkg, for large-flash routers like BE7200 Pro+)
#   - slim: official ts_omit_* router build (~4.3 MiB .rpkg, fits tight-flash routers like BE5100)
#   - slim-shared (alias: shared): slim tailscaled.xz + thin run.sh requiring zteplus-box (omits tailscale-ui)
#   - full-shared: full tailscaled.xz + thin run.sh requiring zteplus-box (omits tailscale-ui)
#   - both: produces both tailscale-arm64.rpkg and tailscale-arm64-slim.rpkg into an output directory
# Packs tailscale-ui + tailscaled into a single deterministic bin/bundle.tar.xz (dict=16MiB,
# ~16 MiB decompress RAM inside the 64 MiB plugin cgroup) to deduplicate shared Go stdlib/runtime.
# Does NOT bundle third-party tailscaled binaries in the repository.
set -euo pipefail
umask 077

export GOTOOLCHAIN=local GOTELEMETRY=off

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="${ZTEPLUS_ROOT:-$(cd "${PLUGIN_DIR}/../.." && pwd)}"
PUB_KEY="${RPKG_PUB_KEY:-}"
SIGN_KEY="${RPKG_SIGN_KEY:-}"
TAILSCALE_VERSION="${TAILSCALE_VERSION:-}"
TAILSCALE_VERSION="${TAILSCALE_VERSION#v}"
if [[ -n "${TAILSCALE_VERSION}" && ! "${TAILSCALE_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "pack.sh: expected TAILSCALE_VERSION like 1.106.8" >&2
  exit 1
fi
TAILSCALE_TAG="${TAILSCALE_TAG:-v${TAILSCALE_VERSION:-1.106.8}}"

# Official upstream Tailscale ts_omit_* router-slim build tags.
# Retains core router features: WireGuard, DERP, LocalAPI, Subnet Router (advertiseroutes),
# Exit Node (advertiseexitnode), osrouter (tailscale0 TUN + routes), iptables runner (needed
# by tailscaled router.Up on Linux), bakedroots, portmapper, health, cachenetmap, lazywg;
# omits cloud/K8s/desktop/SSH/Taildrop/Serve/gVisor/DNS (ZTEPlus owns :1054 DNS).
SLIM_BUILD_TAGS="ts_omit_ace,ts_omit_acme,ts_omit_androidbin,ts_omit_androiddns,ts_omit_appconnectors,ts_omit_aws,ts_omit_bird,ts_omit_c2n,ts_omit_captiveportal,ts_omit_capture,ts_omit_cliconndiag,ts_omit_clientmetrics,ts_omit_clientupdate,ts_omit_cloud,ts_omit_colorable,ts_omit_completion,ts_omit_completion_scripts,ts_omit_conn25,ts_omit_connreject,ts_omit_dbus,ts_omit_debug,ts_omit_debugeventbus,ts_omit_debugportmapper,ts_omit_desktop_sessions,ts_omit_dns,ts_omit_dnsresolvecache,ts_omit_doctor,ts_omit_drive,ts_omit_exitnodehealth,ts_omit_favorites,ts_omit_flashappliance,ts_omit_gro,ts_omit_hujsonconf,ts_omit_identityfederation,ts_omit_kube,ts_omit_linkspeed,ts_omit_linuxdnsfight,ts_omit_logtail,ts_omit_netlog,ts_omit_netstack,ts_omit_networkmanager,ts_omit_oauthkey,ts_omit_outboundproxy,ts_omit_peerapiclient,ts_omit_peerapiserver,ts_omit_portlist,ts_omit_posture,ts_omit_printer,ts_omit_qrcodes,ts_omit_relayserver,ts_omit_remoteconfig,ts_omit_resolved,ts_omit_routecheck,ts_omit_runtimemetrics,ts_omit_sdnotify,ts_omit_serve,ts_omit_serviceclientprefs,ts_omit_ssh,ts_omit_synology,ts_omit_syslog,ts_omit_syspolicy,ts_omit_systray,ts_omit_taildrop,ts_omit_tailnetlock,ts_omit_tap,ts_omit_tpm,ts_omit_tundevstats,ts_omit_useexitnode,ts_omit_useproxy,ts_omit_usermetrics,ts_omit_wakeonlan,ts_omit_webbrowser,ts_omit_webclient"

VARIANT="${TAILSCALE_VARIANT:-}"
if [[ "${1:-}" == "--variant" ]]; then
  VARIANT="${2:-}"
  shift 2
fi

OUT_TARGET="${1:-}"
TAILSCALED_IN="${2:-}"

if [[ -z "${VARIANT}" ]]; then
  if [[ "${TAILSCALE_BUILD_SLIM:-0}" == "1" ]]; then
    VARIANT="slim"
  else
    VARIANT="full"
  fi
fi

case "${VARIANT}" in
  full|slim|both|slim-shared|full-shared|shared) ;;
  *)
    echo "pack.sh: unsupported variant '${VARIANT}' (expected: full, slim, both, slim-shared, full-shared, or shared)" >&2
    exit 1
    ;;
esac
if [[ "${VARIANT}" == "shared" ]]; then
  VARIANT="slim-shared"
fi

SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "${SCRATCH}"' EXIT

PYTHON="$(command -v python3)"
command -v xz >/dev/null 2>&1 || { echo "pack.sh: xz is required" >&2; exit 1; }

verify_arm64_elf() {
  "${PYTHON}" -I -B -S - "$1" <<'PY'
import struct, sys
from pathlib import Path

raw = Path(sys.argv[1]).read_bytes()
if len(raw) < 20 or raw[:4] != b"\x7fELF":
    raise SystemExit("not an ELF binary")
if raw[4] != 2 or struct.unpack_from("<H", raw, 18)[0] != 183:
    raise SystemExit("ELF binary is not linux/arm64 (aarch64)")
PY
}

make_bundle_xz() {
  local ui_bin="$1"
  local ts_bin="$2"
  local out_xz="$3"
  local tmp_tar="${out_xz%.xz}"

  "${PYTHON}" -I -B -S - "${tmp_tar}" "${ui_bin}" "${ts_bin}" <<'PY'
import io, sys, tarfile
from pathlib import Path

out_tar, ui_path, ts_path = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
with tarfile.open(out_tar, "w", format=tarfile.USTAR_FORMAT) as tf:
    for arcname, src in [("tailscale-ui", ui_path), ("tailscaled", ts_path)]:
        data = src.read_bytes()
        ti = tarfile.TarInfo(name=arcname)
        ti.size = len(data)
        ti.mode = 0o755
        ti.mtime = 0
        ti.uid = 0
        ti.gid = 0
        ti.uname = ""
        ti.gname = ""
        tf.addfile(ti, io.BytesIO(data))
PY
  # Single-stream LZMA2 dict=16MiB deduplicates shared Go stdlib/runtime across both binaries
  # while staying comfortably within the 64 MiB plugin cgroup (~16.1 MiB decompress RAM).
  xz -9e --lzma2=dict=16MiB --check=crc32 -c "${tmp_tar}" > "${out_xz}"
  rm -f "${tmp_tar}"
}

prepare_full_tailscaled() {
  local input="$1"
  local out_raw="$2"

  if [[ -n "${input}" ]]; then
    if [[ ! -f "${input}" ]]; then
      echo "pack.sh: tailscaled input not found: ${input}" >&2
      exit 1
    fi
    if [[ "${input}" == *.xz ]]; then
      xz -dc "${input}" > "${out_raw}"
    else
      cp "${input}" "${out_raw}"
    fi
    verify_arm64_elf "${out_raw}"
    return 0
  fi

  if [[ "${TAILSCALE_AUTO_FETCH:-0}" != "1" ]]; then
    cat >&2 <<'EOF'
pack.sh: missing tailscaled arm64 binary for full variant.

Usage:
  bash pack.sh [output.rpkg] <path/to/tailscaled-arm64-or-xz>
  TAILSCALE_AUTO_FETCH=1 bash pack.sh [--variant full] [tailscale-arm64.rpkg]
  TAILSCALE_BUILD_SLIM=1 bash pack.sh [--variant slim] [tailscale-arm64-slim.rpkg]
  TAILSCALE_AUTO_FETCH=1 TAILSCALE_BUILD_SLIM=1 bash pack.sh --variant both <out_dir>
EOF
    exit 1
  fi

  local tarball_url
  if [[ -n "${TAILSCALE_VERSION}" ]]; then
    tarball_url="https://pkgs.tailscale.com/stable/tailscale_${TAILSCALE_VERSION}_arm64.tgz"
  else
    echo "Fetching latest official Tailscale stable arm64 tarball metadata..."
    tarball_url="$("${PYTHON}" -I -B -S - <<'PY'
import json, urllib.request
with urllib.request.urlopen("https://pkgs.tailscale.com/stable/?mode=json", timeout=20) as resp:
    data = json.loads(resp.read().decode("utf-8"))
tgz = data.get("Tarballs", {}).get("arm64", "")
if not tgz or "/" in tgz or ".." in tgz or not tgz.endswith(".tgz"):
    raise SystemExit("unexpected arm64 tarball entry")
print("https://pkgs.tailscale.com/stable/" + tgz)
PY
)"
  fi
  echo "Downloading ${tarball_url}..."
  curl -fsSL "${tarball_url}" -o "${SCRATCH}/tailscale.tgz"
  "${PYTHON}" -I -B -S - "${SCRATCH}/tailscale.tgz" "${out_raw}" <<'PY'
import sys, tarfile
tgz_path, out_path = sys.argv[1], sys.argv[2]
with tarfile.open(tgz_path, "r:gz") as tf:
    member = next((m for m in tf.getmembers() if m.isfile() and m.name.endswith("/tailscaled")), None)
    if member is None:
        raise SystemExit("tailscaled binary not found in archive")
    src = tf.extractfile(member)
    if src is None:
        raise SystemExit("failed to read tailscaled from archive")
    with open(out_path, "wb") as dst:
        dst.write(src.read())
PY
  verify_arm64_elf "${out_raw}"
}

prepare_slim_tailscaled() {
  local input="$1"
  local out_raw="$2"

  if [[ -n "${input}" ]]; then
    prepare_full_tailscaled "${input}" "${out_raw}"
    return 0
  fi

  local src_dir="${TAILSCALE_SRC_DIR:-}"
  if [[ -z "${src_dir}" ]]; then
    if [[ "${TAILSCALE_BUILD_SLIM:-0}" != "1" ]]; then
      cat >&2 <<'EOF'
pack.sh: slim variant requires a local binary, TAILSCALE_SRC_DIR, or TAILSCALE_BUILD_SLIM=1.

Example:
  TAILSCALE_BUILD_SLIM=1 bash pack.sh --variant slim tailscale-arm64-slim.rpkg
EOF
      exit 1
    fi
    src_dir="${SCRATCH}/tailscale-src"
    echo "Cloning official Tailscale ${TAILSCALE_TAG} source for router-slim build..."
    git clone --depth 1 --branch "${TAILSCALE_TAG}" https://github.com/tailscale/tailscale.git "${src_dir}" >/dev/null
  fi

  echo "Cross-compiling linux/arm64 slim tailscaled (${TAILSCALE_TAG}) with ts_omit_* tags..."
  (
    cd "${src_dir}"
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
      -tags "${SLIM_BUILD_TAGS}" -ldflags="-s -w" -o "${out_raw}" ./cmd/tailscaled
  )
  verify_arm64_elf "${out_raw}"
}

echo "[1/4] Building rpkg CLI..."
(
  cd "${REPO_ROOT}/src/zteplus"
  GOPROXY=off GOSUMDB=off go build -trimpath -buildvcs=false -o "${SCRATCH}/rpkg" ./cmd/rpkg
)
pack_one() {
  local label="$1"
  local out_pkg="$2"
  local ts_raw="$3"
  local shared_mode="${4:-0}"
  local variant_file="${SCRATCH}/variant-${label}"
  local manifest_path="${PLUGIN_DIR}/manifest.json"
  local ui_bin=""
  local ts_xz=""
  local bundle_xz=""

  printf '%s\n' "${label}" > "${variant_file}"

  mkdir -p "$(dirname "${out_pkg}")"
  local pack_args=(
    pack
    -format tar
    -asset "bin/run.sh=${PLUGIN_DIR}/bin/run.sh"
    -asset "bin/variant=${variant_file}"
    -asset "scripts/net_up.sh=${PLUGIN_DIR}/scripts/net_up.sh"
    -asset "scripts/net_down.sh=${PLUGIN_DIR}/scripts/net_down.sh"
    -asset "scripts/status.sh=${PLUGIN_DIR}/scripts/status.sh"
    -asset "scripts/br0_fwd.sh=${PLUGIN_DIR}/scripts/br0_fwd.sh"
    -asset "THIRD_PARTY_LICENSES.txt=${PLUGIN_DIR}/THIRD_PARTY_LICENSES.txt"
    -asset "README.md=${PLUGIN_DIR}/README.md"
    -out "${out_pkg}"
  )

  if [[ "${shared_mode}" == "1" ]]; then
    manifest_path="${SCRATCH}/manifest-${label}-shared.json"
    "${PYTHON}" -I -B -S - "${PLUGIN_DIR}/manifest.json" "${manifest_path}" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    m = json.load(f)
m["min_host_version"] = "2.1.0"
req_min = (m.get("requires_pkg") or {}).get("min_version") or "2.3.1"
m["requires_pkg"] = {
    "id": "zteplus-box",
    "min_version": req_min,
    "repo": "MiohalationM/zteplus-plugin-box",
    "optional": False,
}
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2, ensure_ascii=False)
    f.write("\n")
PY
    ts_xz="${SCRATCH}/tailscaled-${label}.xz"
    xz -T1 -9e --lzma2=dict=16MiB --check=crc32 -c "${ts_raw}" > "${ts_xz}"
    pack_args+=(-asset "bin/tailscaled.xz=${ts_xz}")
  else
    ui_bin="${SCRATCH}/tailscale-ui-${label}"
    bundle_xz="${SCRATCH}/bundle-${label}.tar.xz"
    # --variant both needs a separate controller for each bundle.
    (
      cd "${PLUGIN_DIR}"
      GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
        -ldflags="-s -w -X zteplus-plugin-tailscale/applet.buildVariant=${label}" -o "${ui_bin}" ./cmd/tailscale-ui
    )
    make_bundle_xz "${ui_bin}" "${ts_raw}" "${bundle_xz}"
    pack_args+=(-asset "bin/bundle.tar.xz=${bundle_xz}")
  fi

  pack_args+=(-manifest "${manifest_path}")
  if [[ -n "${SIGN_KEY}" ]]; then
    pack_args+=(-key "${SIGN_KEY}")
  fi
  "${SCRATCH}/rpkg" "${pack_args[@]}" > "${SCRATCH}/packed-${label}-${shared_mode}.json"

  local go_verify=(verify -in "${out_pkg}")
  local py_verify=(--in "${out_pkg}")
  if [[ -n "${PUB_KEY}" ]]; then
    go_verify+=(-pub "${PUB_KEY}")
    py_verify+=(--pub "${PUB_KEY}")
  fi
  "${SCRATCH}/rpkg" "${go_verify[@]}" > "${SCRATCH}/go-verified-${label}-${shared_mode}.json"
  env -i HOME="${SCRATCH}" PATH='' "${PYTHON}" -I -B -S \
    "${REPO_ROOT}/tools/verify_rpkg.py" "${py_verify[@]}" > "${SCRATCH}/py-verified-${label}-${shared_mode}.json"

  local size ts_bin_size
  size="$(wc -c < "${out_pkg}" | tr -d ' ')"
  ts_bin_size="$(wc -c < "${ts_raw}" | tr -d ' ')"
  if [[ "${shared_mode}" == "1" ]]; then
    local ts_xz_size
    ts_xz_size="$(wc -c < "${ts_xz}" | tr -d ' ')"
    echo "Packed [${label}-shared] ${out_pkg} (${size} B; tailscaled.xz ${ts_xz_size} B; raw tailscaled ${ts_bin_size} B; omits tailscale-ui)"
  else
    local ui_bin_size bundle_size
    ui_bin_size="$(wc -c < "${ui_bin}" | tr -d ' ')"
    bundle_size="$(wc -c < "${bundle_xz}" | tr -d ' ')"
    echo "Packed [${label}] ${out_pkg} (${size} B; bundle.tar.xz ${bundle_size} B; raw tailscale-ui ${ui_bin_size} B + tailscaled ${ts_bin_size} B)"
  fi
}

if [[ "${VARIANT}" == "both" ]]; then
  OUT_DIR="${OUT_TARGET:-${PLUGIN_DIR}}"
  echo "[2/4] Preparing full tailscaled arm64 binary..."
  prepare_full_tailscaled "${TAILSCALED_IN}" "${SCRATCH}/tailscaled-full"
  echo "[3/4] Preparing slim tailscaled arm64 binary..."
  prepare_slim_tailscaled "" "${SCRATCH}/tailscaled-slim"
  echo "[4/4] Packing and dual-verifying both full and slim .rpkg archives..."
  pack_one "full" "${OUT_DIR}/tailscale-arm64.rpkg" "${SCRATCH}/tailscaled-full" 0
  pack_one "slim" "${OUT_DIR}/tailscale-arm64-slim.rpkg" "${SCRATCH}/tailscaled-slim" 0
elif [[ "${VARIANT}" == "slim-shared" ]]; then
  OUT_PKG="${OUT_TARGET:-${PLUGIN_DIR}/tailscale-arm64-slim-shared.rpkg}"
  echo "[2/4] Preparing slim tailscaled arm64 binary..."
  prepare_slim_tailscaled "${TAILSCALED_IN}" "${SCRATCH}/tailscaled-slim"
  echo "[3/4] Packing deterministic slim-shared .rpkg archive (requires zteplus-box)..."
  echo "[4/4] Dual-verifying with Go rpkg and Python verify_rpkg.py..."
  pack_one "slim" "${OUT_PKG}" "${SCRATCH}/tailscaled-slim" 1
elif [[ "${VARIANT}" == "full-shared" ]]; then
  OUT_PKG="${OUT_TARGET:-${PLUGIN_DIR}/tailscale-arm64-full-shared.rpkg}"
  echo "[2/4] Preparing full tailscaled arm64 binary..."
  prepare_full_tailscaled "${TAILSCALED_IN}" "${SCRATCH}/tailscaled-full"
  echo "[3/4] Packing deterministic full-shared .rpkg archive (requires zteplus-box)..."
  echo "[4/4] Dual-verifying with Go rpkg and Python verify_rpkg.py..."
  pack_one "full" "${OUT_PKG}" "${SCRATCH}/tailscaled-full" 1
elif [[ "${VARIANT}" == "slim" ]]; then
  OUT_PKG="${OUT_TARGET:-${PLUGIN_DIR}/tailscale-arm64-slim.rpkg}"
  echo "[2/4] Preparing slim tailscaled arm64 binary..."
  prepare_slim_tailscaled "${TAILSCALED_IN}" "${SCRATCH}/tailscaled-slim"
  echo "[3/4] Packing deterministic slim .rpkg archive..."
  echo "[4/4] Dual-verifying with Go rpkg and Python verify_rpkg.py..."
  pack_one "slim" "${OUT_PKG}" "${SCRATCH}/tailscaled-slim" 0
else
  OUT_PKG="${OUT_TARGET:-${PLUGIN_DIR}/tailscale-arm64.rpkg}"
  echo "[2/4] Preparing full tailscaled arm64 binary..."
  prepare_full_tailscaled "${TAILSCALED_IN}" "${SCRATCH}/tailscaled-full"
  echo "[3/4] Packing deterministic full .rpkg archive..."
  echo "[4/4] Dual-verifying with Go rpkg and Python verify_rpkg.py..."
  pack_one "full" "${OUT_PKG}" "${SCRATCH}/tailscaled-full" 0
fi
