#!/usr/bin/env bash
set -euo pipefail
REPO="${REPO:-/mnt/d/Code_WorkSpace/llm-powered-firewall}"
LOG=/var/log/phase3-lab/zeek
PID=/var/run/phase3-lab/zeek.pid
mkdir -p "$LOG" /var/run/phase3-lab
if [[ -f "$PID" ]]; then
  kill "$(cat "$PID")" 2>/dev/null || true
  rm -f "$PID"
fi
cd "$LOG"
nohup ip netns exec p3gw /opt/zeek/bin/zeek -i zeek0 -C \
  "$REPO/gateway/zeek/realtime.zeek" >"$LOG/zeek.stdout.log" 2>&1 &
echo $! >"$PID"
sleep 2
echo "zeek pid: $(cat "$PID")"
ls -1 "$LOG"
tail -n 20 "$LOG/zeek.stdout.log" || true
