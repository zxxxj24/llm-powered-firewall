#!/usr/bin/env bash
# Phase-3 isolated dual-port transparent bridge laboratory.
#
# This script only creates/removes network namespaces whose names start with
# "p3".  It never touches the host's physical NICs, default route, Docker
# networks or nftables rules.  Run it as root inside a disposable Linux VM or
# WSL2 distribution:
#
#   sudo ./gateway/lab/lab.sh up
#   sudo ./gateway/lab/lab.sh status
#   sudo ./gateway/lab/lab.sh down
#
# Topology:
#
#   p3cli 10.10.1.2/24 --.
#                        +-- p3sw (br-lan) -- lan0 [p3gw IPS] wan0 -- p3wan -- p3inet 203.0.113.10/24
#   p3lan 10.10.1.10/24 -'                                   |
#                                                        mgmt0 192.0.2.2/24
#                                                             |
#                                                     veth-mgmt-host 192.0.2.1/24 (host)
#
# The gateway is an L2 transparent bridge.  It has no IP address on wan0/lan0
# and does not route or NAT.  p3wan is the upstream router used only to provide
# the "Internet" side and a DNAT target for the inbound test.

set -euo pipefail

NS_GW=p3gw
NS_CLI=p3cli
NS_LAN=p3lan
NS_WAN=p3wan
NS_INET=p3inet
NS_SW=p3sw
ALL_NS=("$NS_GW" "$NS_CLI" "$NS_LAN" "$NS_WAN" "$NS_INET" "$NS_SW")

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: run as root (network namespaces are required)" >&2
    exit 2
  fi
}

disable_offload() {
  local ns=$1 dev=$2 opt
  for opt in tx rx gso gro tso; do
    ip netns exec "$ns" ethtool -K "$dev" "$opt" off >/dev/null 2>&1 || true
  done
}

cleanup() {
  for ns in "${ALL_NS[@]}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
  ip link del veth-mgmt-host 2>/dev/null || true
}

up() {
  require_root
  if ip netns list | awk '{print $1}' | grep -qx "$NS_GW"; then
    echo "ERROR: $NS_GW already exists; run '$0 down' first" >&2
    exit 1
  fi

  for ns in "${ALL_NS[@]}"; do
    ip netns add "$ns"
    # Avoid IPv6 neighbour-discovery noise in the capture/analysis path.
    ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 || true
  done

  # LAN switch: client, protected server and the gateway's lan0 port.
  ip link add veth-sw-gw type veth peer name lan0
  ip link add veth-sw-cli type veth peer name veth-cli
  ip link add veth-sw-srv type veth peer name veth-srv
  ip link set veth-sw-gw netns "$NS_SW"
  ip link set veth-sw-cli netns "$NS_SW"
  ip link set veth-sw-srv netns "$NS_SW"
  ip link set lan0 netns "$NS_GW"
  ip link set veth-cli netns "$NS_CLI"
  ip link set veth-srv netns "$NS_LAN"

  # Upstream router to gateway (the IPS bridge's WAN port) and to the
  # simulated Internet host.
  ip link add wan0 type veth peer name veth-wan-gw
  ip link add veth-wan-inet type veth peer name veth-inet
  ip link set wan0 netns "$NS_GW"
  ip link set veth-wan-gw netns "$NS_WAN"
  ip link set veth-wan-inet netns "$NS_WAN"
  ip link set veth-inet netns "$NS_INET"

  # Separate management link.  It is never attached to the bridge or to the
  # Suricata/Zeek capture interfaces.
  ip link add mgmt0 type veth peer name veth-mgmt-host
  ip link set mgmt0 netns "$NS_GW"
  ip addr add 192.0.2.1/24 dev veth-mgmt-host
  ip link set veth-mgmt-host up

  # LAN switch.
  ip netns exec "$NS_SW" ip link add br-lan type bridge
  ip netns exec "$NS_SW" ip link set br-lan up
  for port in veth-sw-gw veth-sw-cli veth-sw-srv; do
    ip netns exec "$NS_SW" ip link set "$port" master br-lan
    ip netns exec "$NS_SW" ip link set "$port" up
    disable_offload "$NS_SW" "$port"
  done

  # LAN client.
  ip netns exec "$NS_CLI" ip link set lo up
  ip netns exec "$NS_CLI" ip addr add 10.10.1.2/24 dev veth-cli
  ip netns exec "$NS_CLI" ip link set veth-cli up
  disable_offload "$NS_CLI" veth-cli
  ip netns exec "$NS_CLI" ip route add default via 10.10.1.1

  # Protected internal server.
  ip netns exec "$NS_LAN" ip link set lo up
  ip netns exec "$NS_LAN" ip addr add 10.10.1.10/24 dev veth-srv
  ip netns exec "$NS_LAN" ip link set veth-srv up
  disable_offload "$NS_LAN" veth-srv
  ip netns exec "$NS_LAN" ip route add default via 10.10.1.1

  # Simulated Internet client/server.
  ip netns exec "$NS_INET" ip link set lo up
  ip netns exec "$NS_INET" ip addr add 203.0.113.10/24 dev veth-inet
  ip netns exec "$NS_INET" ip link set veth-inet up
  disable_offload "$NS_INET" veth-inet
  ip netns exec "$NS_INET" ip route add default via 203.0.113.1

  # Upstream router: forwarding + NAT + DNAT of the published test service.
  ip netns exec "$NS_WAN" ip link set lo up
  ip netns exec "$NS_WAN" ip addr add 10.10.1.1/24 dev veth-wan-gw
  ip netns exec "$NS_WAN" ip addr add 203.0.113.1/24 dev veth-wan-inet
  ip netns exec "$NS_WAN" ip link set veth-wan-gw up
  ip netns exec "$NS_WAN" ip link set veth-wan-inet up
  disable_offload "$NS_WAN" veth-wan-gw
  disable_offload "$NS_WAN" veth-wan-inet
  ip netns exec "$NS_WAN" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$NS_WAN" sysctl -qw net.ipv4.conf.all.rp_filter=0
  ip netns exec "$NS_WAN" nft -f - <<'NFT'
table ip p3nat {
  chain prerouting {
    type nat hook prerouting priority -100; policy accept;
    iifname "veth-wan-inet" ip daddr 203.0.113.1 tcp dport 80 dnat to 10.10.1.10:80
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    oifname "veth-wan-inet" ip saddr 10.10.1.0/24 masquerade
  }
}
table ip p3filter {
  chain forward {
    type filter hook forward priority 0; policy accept;
  }
}
NFT

  # Transparent gateway: no L3 address on wan0/lan0, no forwarding/NAT.
  ip netns exec "$NS_GW" ip link set lo up
  ip netns exec "$NS_GW" ip link set wan0 up
  ip netns exec "$NS_GW" ip link set lan0 up
  ip netns exec "$NS_GW" ip link set wan0 mtu 1500
  ip netns exec "$NS_GW" ip link set lan0 mtu 1500
  disable_offload "$NS_GW" wan0
  disable_offload "$NS_GW" lan0
  ip netns exec "$NS_GW" sysctl -qw net.ipv4.ip_forward=0
  ip netns exec "$NS_GW" ip addr add 192.0.2.2/24 dev mgmt0
  ip netns exec "$NS_GW" ip link set mgmt0 up

  # Zeek receives a mirror copy from both bridge ports.  Only ingress is
  # mirrored, so each direction is observed once.
  ip netns exec "$NS_GW" ip link add zeek0 type dummy
  ip netns exec "$NS_GW" ip link set zeek0 up
  for port in wan0 lan0; do
    ip netns exec "$NS_GW" tc qdisc add dev "$port" clsact
    ip netns exec "$NS_GW" tc filter add dev "$port" ingress matchall \
      action mirred egress mirror dev zeek0
  done

  echo "Phase-3 lab is up."
  status
}

down() {
  require_root
  cleanup
  echo "Phase-3 lab namespaces removed."
}

status() {
  require_root
  echo "=== p3gw interfaces (wan0/lan0 have no L3 address) ==="
  ip netns exec "$NS_GW" ip -br addr
  echo "=== p3gw tc mirror counters ==="
  ip netns exec "$NS_GW" tc -s filter show dev wan0 ingress || true
  ip netns exec "$NS_GW" tc -s filter show dev lan0 ingress || true
  echo "=== p3cli routes ==="
  ip netns exec "$NS_CLI" ip route
  echo "=== p3lan routes ==="
  ip netns exec "$NS_LAN" ip route
  echo "=== p3wan routes/NAT ==="
  ip netns exec "$NS_WAN" ip route
  ip netns exec "$NS_WAN" nft list ruleset
  echo "=== p3inet routes ==="
  ip netns exec "$NS_INET" ip route
  echo "=== host management route ==="
  ip route show 192.0.2.0/24 || true
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  status) status ;;
  *)
    echo "usage: $0 {up|down|status}" >&2
    exit 2
    ;;
esac
