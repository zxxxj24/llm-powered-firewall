#!/usr/bin/env bash
set -euo pipefail
PID=/var/run/phase3-lab/suricata.pid
echo "=== stop Suricata (IPS fails closed) ==="
if [[ -f "$PID" ]]; then kill "$(cat "$PID")" 2>/dev/null || true; fi
rm -f "$PID"
sleep 2
echo "=== forwarding while Suricata is down (expected FAIL) ==="
code=$(ip netns exec p3cli timeout 5 curl -sS -o /dev/null -w '%{http_code}' http://203.0.113.10/ 2>/dev/null || true)
echo "suricata_down_curl=${code:-FAIL}"
echo "=== restart Suricata ==="
/mnt/d/Code_WorkSpace/llm-powered-firewall/gateway/lab/restart-suricata.sh
sleep 2
echo "=== forwarding after restart ==="
code=$(ip netns exec p3cli timeout 6 curl -sS -o /dev/null -w '%{http_code}' http://203.0.113.10/ 2>/dev/null || true)
echo "suricata_up_curl=${code:-FAIL}"
