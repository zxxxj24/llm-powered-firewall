#!/usr/bin/env bash
# Apply the L2 transparent-bridge interface baseline for AF_PACKET IPS.
#
# This script deliberately does NOT create a Linux bridge, does NOT add IP
# addresses to WAN/LAN, and does NOT configure NAT or forwarding.  Suricata is
# the forwarding path.  Run only with console/BMC access.
set -euo pipefail

WAN=""; LAN=""; MGMT=""; MTU=1500; APPLY=0; FORCE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --wan) WAN="${2:-}"; shift 2 ;;
    --lan) LAN="${2:-}"; shift 2 ;;
    --mgmt) MGMT="${2:-}"; shift 2 ;;
    --mtu) MTU="${2:-}"; shift 2 ;;
    --apply) APPLY=1; shift ;;
    --force) FORCE=1; shift ;;
    *) echo "usage: $0 --wan IFACE --lan IFACE [--mgmt IFACE] [--mtu 1500] --apply [--force]" >&2; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then echo "ERROR: run as root" >&2; exit 2; fi
if [[ -z "$WAN" || -z "$LAN" ]]; then echo "ERROR: --wan and --lan are required" >&2; exit 2; fi
if [[ "$WAN" == "$LAN" ]]; then echo "ERROR: WAN and LAN must differ" >&2; exit 2; fi
for dev in "$WAN" "$LAN"; do
  ip link show dev "$dev" >/dev/null 2>&1 || { echo "ERROR: missing interface $dev" >&2; exit 2; }
done
if [[ -n "$MGMT" && ( "$MGMT" == "$WAN" || "$MGMT" == "$LAN" ) ]]; then
  echo "ERROR: management interface must be separate from WAN/LAN" >&2
  exit 2
fi
if [[ "$APPLY" -ne 1 ]]; then
  echo "DRY RUN: would configure WAN=$WAN LAN=$LAN MTU=$MTU; pass --apply to change"
  exit 0
fi

STATE_DIR=/var/lib/phase3
mkdir -p "$STATE_DIR"
STAMP=$(date +%Y%m%d-%H%M%S)
STATE="$STATE_DIR/network-before-$STAMP.json"
python3 - "$STATE" "$WAN" "$LAN" <<'PY'
import json, subprocess, sys
from datetime import datetime, timezone

state_path, wan, lan = sys.argv[1:4]

def j(*args):
    return json.loads(subprocess.check_output(["ip", "-j", *args], text=True))

payload = {
    "captured_at": datetime.now(timezone.utc).isoformat(),
    "wan": j("link", "show", "dev", wan),
    "lan": j("link", "show", "dev", lan),
    "wan_addr": j("addr", "show", "dev", wan),
    "lan_addr": j("addr", "show", "dev", lan),
    "routes": j("route"),
}
with open(state_path, "w", encoding="utf-8") as handle:
    json.dump(payload, handle, ensure_ascii=False, indent=2)
    handle.write("\n")
PY
echo "saved pre-change state: $STATE"

if ip route show default | grep -q "dev $WAN" && [[ "$FORCE" -ne 1 ]]; then
  echo "ERROR: $WAN carries the default route; refusing without --force" >&2
  exit 3
fi
if ip -br addr show dev "$WAN" | grep -q 'inet' && [[ "$FORCE" -ne 1 ]]; then
  echo "ERROR: $WAN already has an IPv4 address; refusing without --force" >&2
  exit 3
fi
if ip -br addr show dev "$LAN" | grep -q 'inet' && [[ "$FORCE" -ne 1 ]]; then
  echo "ERROR: $LAN already has an IPv4 address; refusing without --force" >&2
  exit 3
fi

for dev in "$WAN" "$LAN"; do
  ip link set dev "$dev" mtu "$MTU"
  ip link set dev "$dev" up
  if command -v ethtool >/dev/null 2>&1; then
    for opt in tx rx gso gro tso; do
      ethtool -K "$dev" "$opt" off >/dev/null 2>&1 || true
    done
  fi
done

# L2 IPS does not use the kernel IP forwarding path.  Keep it off explicitly so
# no one mistakes this profile for a routed/NAT gateway.
sysctl -qw net.ipv4.ip_forward=0 || true

echo "configured WAN=$WAN LAN=$LAN MTU=$MTU (no IP, no bridge, no NAT)"
echo "next: install/start Suricata with gateway/suricata/suricata-ips.yaml"
echo "rollback guidance: gateway/network/rollback.md (state file $STATE)"
