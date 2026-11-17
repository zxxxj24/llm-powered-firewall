#!/usr/bin/env bash
set -uo pipefail
PID_DIR=/var/run/phase3-lab
if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run as root" >&2
  exit 2
fi
for name in detector executor collector api; do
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
echo "phase3 control processes stopped"
