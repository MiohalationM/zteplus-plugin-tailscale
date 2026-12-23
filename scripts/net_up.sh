#!/bin/sh
set -eu

LAN_BR="${RPKG_LAN_BRIDGE:-br0}"
# Reject special sysctl directories as well as invalid interface names.
case "$LAN_BR" in
  .|..|all|default|-*|*[!a-zA-Z0-9_.-]*|????????????????*)
    echo "invalid RPKG_LAN_BRIDGE" >&2
    exit 1
    ;;
esac

# Never mutate global /proc/sys/net/ipv4/ip_forward — ZTE BE5100 keeps it 0 for FFE offload.
# Wait up to 6s for tailscale0. If running in userspace-networking, skip TUN sysctl cleanly.
i=0
while [ ! -e /sys/class/net/tailscale0 ] && [ "$i" -lt 6 ]; do
  sleep 1
  i=$((i + 1))
done

if [ ! -e /sys/class/net/tailscale0 ]; then
  # The controller publishes the build requirement before serving HTTP.
  # Read data only, never evaluate runtime files as shell commands.
  mode_file="${RPKG_RUNTIME_DIR:-/tmp/zteplus-tailscale}/mode.env"
  mode=""
  if [ -f "$mode_file" ]; then
    IFS= read -r mode < "$mode_file" || mode=""
  fi
  case "$mode" in
    TUN_REQUIRED=1)
      echo "tailscale net_up: slim requires kernel TUN, tailscale0 missing after 6s. Check /dev/net/tun or install full." >&2
      exit 1
      ;;
    TUN_REQUIRED=0) echo "tailscale net_up: userspace-networking, skipping TUN rules" ;;
    *) echo "tailscale net_up: missing or invalid mode.env and no tailscale0" >&2; exit 1 ;;
  esac
  exit 0
fi

# Per-interface forwarding and rp_filter only.
if [ -w /proc/sys/net/ipv4/conf/tailscale0/forwarding ]; then
  echo 1 > /proc/sys/net/ipv4/conf/tailscale0/forwarding
fi
if [ -w /proc/sys/net/ipv4/conf/tailscale0/rp_filter ]; then
  echo 0 > /proc/sys/net/ipv4/conf/tailscale0/rp_filter
fi
SCRIPT_DIR="${0%/*}"
if [ "${SCRIPT_DIR}" = "$0" ]; then SCRIPT_DIR="."; fi
sh "${SCRIPT_DIR}/br0_fwd.sh" tailscale up

if ! command -v iptables >/dev/null 2>&1; then
  echo "tailscale net_up: iptables not found, skipping firewall rules" >&2
  exit 0
fi

# Legacy iptables 1.4.13 compatible syntax: NO -w and NO -m conntrack (use -m state).
IN_CHAIN="ZTEPLUS_PLUG_TAILSCALE_IN"
FWD_CHAIN="ZTEPLUS_PLUG_TAILSCALE_FWD"
NAT_CHAIN="ZTEPLUS_PLUG_TAILSCALE_NAT"

# INPUT: allow authenticated Tailnet peers to reach :9099 and LAN DNS :53 despite ZTEPLUS_SEC_GUARD.
iptables -t filter -N "${IN_CHAIN}" 2>/dev/null || true
iptables -t filter -F "${IN_CHAIN}"
iptables -t filter -A "${IN_CHAIN}" -i tailscale0 -j ACCEPT
while iptables -t filter -D INPUT -i tailscale0 -j "${IN_CHAIN}" 2>/dev/null; do :; done
iptables -t filter -I INPUT 1 -i tailscale0 -j "${IN_CHAIN}"

# FORWARD: allow subnet-router traffic to the LAN bridge and exit-node traffic from tailscale0.
iptables -t filter -N "${FWD_CHAIN}" 2>/dev/null || true
iptables -t filter -F "${FWD_CHAIN}"
iptables -t filter -A "${FWD_CHAIN}" -i tailscale0 -o "${LAN_BR}" -j ACCEPT
iptables -t filter -A "${FWD_CHAIN}" -i "${LAN_BR}" -o tailscale0 -m state --state RELATED,ESTABLISHED -j ACCEPT
iptables -t filter -A "${FWD_CHAIN}" -i tailscale0 -j ACCEPT
iptables -t filter -A "${FWD_CHAIN}" -o tailscale0 -m state --state RELATED,ESTABLISHED -j ACCEPT
while iptables -t filter -D FORWARD -j "${FWD_CHAIN}" 2>/dev/null; do :; done
iptables -t filter -I FORWARD 1 -j "${FWD_CHAIN}"

# NAT POSTROUTING: masquerade Tailnet CGNAT sources to LAN (subnet router) and WAN (exit node).
iptables -t nat -N "${NAT_CHAIN}" 2>/dev/null || true
iptables -t nat -F "${NAT_CHAIN}"
iptables -t nat -A "${NAT_CHAIN}" -s 100.64.0.0/10 -o "${LAN_BR}" -j MASQUERADE
iptables -t nat -A "${NAT_CHAIN}" -s 100.64.0.0/10 ! -o tailscale0 -j MASQUERADE
while iptables -t nat -D POSTROUTING -j "${NAT_CHAIN}" 2>/dev/null; do :; done
iptables -t nat -I POSTROUTING 1 -j "${NAT_CHAIN}"
