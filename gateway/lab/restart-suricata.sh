#!/usr/bin/env bash
set -euo pipefail
REPO="${REPO:-/mnt/d/Code_WorkSpace/llm-powered-firewall}"
PID_DIR=/var/run/phase3-lab
PIDFILE="$PID_DIR/suricata.pid"
mkdir -p "$PID_DIR"
if [[ -f "$PIDFILE" ]]; then
  pid=$(cat "$PIDFILE" || true)
  if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" || true
    for _ in $(seq 1 30); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.2
    done
  fi
  rm -f "$PIDFILE"
fi
# Also stop a lab Suricata that lost its pidfile.
pkill -f 'suricata .*phase3-lab.yaml' 2>/dev/null || true
sleep 1
install -m 0644 "$REPO/gateway/suricata/suricata-ips.yaml" /etc/suricata/phase3-lab.yaml
install -m 0644 "$REPO/gateway/suricata/phase3-enforcement.rules" /etc/suricata/rules/phase3-enforcement.rules
mkdir -p /var/lib/suricata/data
mkdir -p /var/log/phase3-lab/suricata
ip netns exec p3gw suricata -T -c /etc/suricata/phase3-lab.yaml \
  -s /etc/suricata/rules/inline-test.rules -k none \
  >/var/log/phase3-lab/suricata-config-test.log 2>&1
ip netns exec p3gw suricata -c /etc/suricata/phase3-lab.yaml \
  -s /etc/suricata/rules/inline-test.rules -l /var/log/phase3-lab/suricata \
  --pidfile "$PIDFILE" -k none --af-packet -D \
  >/var/log/phase3-lab/suricata.stdout.log 2>&1
sleep 2
# Suricata's dataset is intentionally non-durable; rebuild it from active
# policies so a restart does not resurrect an expired block or silently lose
# an unexpired one.
export DATABASE_URL="${DATABASE_URL:-postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/llm_firewall_phase3}"
export PYTHONPATH="$REPO"
/opt/phase3-venv/bin/python "$REPO/gateway/policy_executor/executor.py" \
  --config "$REPO/gateway/lab/config/executor.json" --reconcile \
  >/var/log/phase3-lab/executor-reconcile.log 2>&1 || true
echo "suricata pid: $(cat "$PIDFILE")"
