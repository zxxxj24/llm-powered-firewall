#!/usr/bin/env bash
set -euo pipefail
PID=/var/run/phase3-lab/zeek.pid
echo "=== stop Zeek ==="
if [[ -f "$PID" ]]; then kill "$(cat "$PID")" 2>/dev/null || true; fi
sleep 2
echo "=== forwarding while Zeek is down ==="
for i in 1 2; do
  code=$(ip netns exec p3cli timeout 6 curl -sS -o /dev/null -w '%{http_code}' http://203.0.113.10/ 2>/dev/null || true)
  echo "zeek_down_curl_${i}=${code:-FAIL}"
done
echo "=== Suricata still running? ==="
if [[ -f /var/run/p3-suricata.pid ]] && kill -0 "$(cat /var/run/p3-suricata.pid)" 2>/dev/null; then echo YES; else echo NO; fi
echo "=== restart Zeek ==="
/mnt/d/Code_WorkSpace/llm-powered-firewall/gateway/lab/start-zeek.sh
sleep 2
echo "=== forwarding after Zeek restart ==="
code=$(ip netns exec p3cli timeout 6 curl -sS -o /dev/null -w '%{http_code}' http://203.0.113.10/ 2>/dev/null || true)
echo "zeek_up_curl=${code:-FAIL}"
