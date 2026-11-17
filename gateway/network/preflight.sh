#!/usr/bin/env bash
# Read-only WAN/LAN/MGMT preflight.  This script never modifies networking.
set -euo pipefail

WAN=""
LAN=""
MGMT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --wan) WAN="${2:-}"; shift 2 ;;
    --lan) LAN="${2:-}"; shift 2 ;;
    --mgmt) MGMT="${2:-}"; shift 2 ;;
    *) echo "usage: $0 --wan IFACE --lan IFACE [--mgmt IFACE]" >&2; exit 2 ;;
  esac
done

if [[ -z "$WAN" || -z "$LAN" ]]; then
  echo "ERROR: --wan and --lan are required" >&2
  exit 2
fi

show_iface() {
  local iface=$1 role=$2
  echo "===== $role: $iface ====="
  if ! ip link show dev "$iface" >/dev/null 2>&1; then
    echo "MISSING"
    return 1
  fi
  ip -br link show dev "$iface"
  ip -br addr show dev "$iface"
  echo "mtu=$(cat "/sys/class/net/$iface/mtu" 2>/dev/null || echo unknown)"
  echo "operstate=$(cat "/sys/class/net/$iface/operstate" 2>/dev/null || echo unknown)"
  echo "carrier=$(cat "/sys/class/net/$iface/carrier" 2>/dev/null || echo unknown)"
  echo "driver=$(basename "$(readlink -f "/sys/class/net/$iface/device/driver" 2>/dev/null)" 2>/dev/null || echo unknown)"
  if command -v ethtool >/dev/null 2>&1; then
    ethtool -k "$iface" 2>/dev/null | grep -E 'rx-checksumming|tx-checksumming|generic-segmentation-offload|tcp-segmentation-offload|generic-receive-offload' || true
  fi
  echo
}

rc=0
show_iface "$WAN" WAN || rc=1
show_iface "$LAN" LAN || rc=1
if [[ -n "$MGMT" ]]; then
  show_iface "$MGMT" MGMT || rc=1
fi

echo "===== routes ====="
ip route
echo
echo "===== management address candidates ====="
ip -br addr | grep -vE '^lo|^wan|^lan' || true
echo
echo "===== forwarding / rp_filter ====="
sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter 2>/dev/null || true
echo
echo "===== safety checks ====="
if [[ "$WAN" == "$LAN" ]]; then
  echo "FAIL: WAN and LAN must be different interfaces"
  rc=1
else
  echo "OK: WAN and LAN differ"
fi
if [[ -n "$MGMT" && ( "$MGMT" == "$WAN" || "$MGMT" == "$LAN" ) ]]; then
  echo "FAIL: management interface must not be WAN/LAN"
  rc=1
else
  echo "OK: management interface is separate"
fi
if ip route show default | grep -q "dev $WAN"; then
  echo "WARN: WAN currently carries the default route; changing it can cut off remote access"
fi
if ip route show default | grep -q "dev $LAN"; then
  echo "WARN: LAN currently carries the default route"
fi
if ip -br addr show dev "$WAN" | grep -q 'inet'; then
  echo "WARN: WAN already has an IPv4 address; transparent L2 mode expects no address"
fi
if ip -br addr show dev "$LAN" | grep -q 'inet'; then
  echo "WARN: LAN already has an IPv4 address; transparent L2 mode expects no address"
fi
echo
if [[ $rc -eq 0 ]]; then
  echo "PREFLIGHT: OK (read-only; no changes made)"
else
  echo "PREFLIGHT: ATTENTION REQUIRED"
fi
exit $rc
