#!/usr/bin/env bash
# Stop only the processes started by start-services.sh (pid-file based).
set -uo pipefail

PID_DIR=/var/run/phase3-lab
if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run as root" >&2
  exit 2
fi

for name in detector executor collector zeek http inet-http tls suricata; do
  file="$PID_DIR/$name.pid"
  [[ -f "$file" ]] || continue
  pid=$(cat "$file" 2>/dev/null || true)
  if [[ -n "${pid:-}" ]] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 20); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.2
    done
    kill -9 "$pid" 2>/dev/null || true
  fi
  rm -f "$file"
done

# Fallback for manually started lab processes whose pidfile was lost.
pkill -f 'suricata .*phase3-lab.yaml' 2>/dev/null || true
pkill -f 'zeek -i zeek0' 2>/dev/null || true
rm -f /var/run/p3-suricata.pid

# Suricata may daemonise and detach; the pidfile is authoritative.
if [[ -f "$PID_DIR/suricata.pid" ]] && kill -0 "$(cat "$PID_DIR/suricata.pid")" 2>/dev/null; then
  kill "$(cat "$PID_DIR/suricata.pid")" 2>/dev/null || true
fi
echo "phase3 lab services stopped"
