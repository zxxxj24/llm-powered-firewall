#!/usr/bin/env bash
# Start the management/control processes for the Phase-3 lab.
set -euo pipefail
REPO="${REPO:-/mnt/d/Code_WorkSpace/llm-powered-firewall}"
VENV="${VENV:-/opt/phase3-venv}"
LAB_LOG=/var/log/phase3-lab
LAB_STATE=/var/lib/phase3-lab
PID_DIR=/var/run/phase3-lab
DATABASE_URL="${DATABASE_URL:-postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/llm_firewall_phase3}"

# The lab API must NOT share a port with the Docker Compose backend, which
# publishes :8000 on the Windows host and is forwarded into WSL.  When both use
# 8000 the Compose container wins the bind, the lab uvicorn dies with
# EADDRINUSE, and the acceptance run silently talks to the wrong service.
# 8100 is reserved for the lab control plane.
API_PORT="${LAB_API_PORT:-8100}"
export LAB_API_PORT="$API_PORT"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run as root" >&2
  exit 2
fi
mkdir -p "$LAB_STATE" "$PID_DIR" "$LAB_LOG"
"$REPO/gateway/lab/stop-control.sh" >/dev/null 2>&1 || true
pkill -f 'backend/realtime/collector.py' 2>/dev/null || true
pkill -f 'gateway/policy_executor/executor.py' 2>/dev/null || true
pkill -f 'gateway/policy_detector/detector.py' 2>/dev/null || true
pkill -f 'uvicorn backend.main:app' 2>/dev/null || true
sleep 1

export PYTHONPATH="$REPO"
export DATABASE_URL
export DATA_ROOT="$REPO/data"
export SAMPLE_DIR="$REPO/data/test_samples"
export CORAZA_AUDIT_LOG="$LAB_LOG/coraza/audit.log"
export POLICY_WHITELIST="127.0.0.0/8,10.10.1.1/32"

# Fail loudly instead of letting uvicorn die quietly on a stolen port.
if ss -ltn 2>/dev/null | grep -qE "[.:]${API_PORT}[[:space:]]"; then
  echo "ERROR: lab API port ${API_PORT} is already in use; refusing to start" >&2
  echo "       hint: choose a free LAB_API_PORT, or stop the process holding it" >&2
  exit 3
fi

nohup "$VENV/bin/uvicorn" backend.main:app --host 127.0.0.1 --port "$API_PORT" \
  >"$LAB_LOG/api.log" 2>&1 &
echo $! >"$PID_DIR/api.pid"

nohup "$VENV/bin/python" "$REPO/backend/realtime/collector.py" \
  --config "$REPO/gateway/lab/config/collector.json" \
  >"$LAB_LOG/collector.log" 2>&1 &
echo $! >"$PID_DIR/collector.pid"

nohup "$VENV/bin/python" "$REPO/gateway/policy_executor/executor.py" \
  --config "$REPO/gateway/lab/config/executor.json" \
  >"$LAB_LOG/executor.log" 2>&1 &
echo $! >"$PID_DIR/executor.pid"

nohup "$VENV/bin/python" "$REPO/gateway/policy_detector/detector.py" \
  --config "$REPO/gateway/lab/config/detector.json" \
  >"$LAB_LOG/detector.log" 2>&1 &
echo $! >"$PID_DIR/detector.pid"

sleep 3
for name in api collector executor detector; do
  pid=$(cat "$PID_DIR/$name.pid")
  if kill -0 "$pid" 2>/dev/null; then echo "$name running ($pid)"; else echo "$name NOT RUNNING ($pid)"; fi
done
