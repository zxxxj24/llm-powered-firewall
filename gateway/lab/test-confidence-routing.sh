#!/usr/bin/env bash
set -u
REPO=/mnt/d/Code_WorkSpace/llm-powered-firewall
EVID="$REPO/docs/evidence/phase4"
DB=llm_firewall_phase3
mkdir -p "$EVID"
export PGPASSWORD=phase3-lab-password

echo "=== before ==="
psql -h 127.0.0.1 -U firewall -d "$DB" -tAc \
  "select 'policies='||count(*) from policies; select 'analysis='||count(*) from analysis_requests;" \
  | tee "$EVID/routing-before.txt"

echo "=== send 25-port SYN probe from p3cli ==="
ip netns exec p3cli python3 - <<'PY'
import socket
for port in range(20000, 20025):
    s = socket.socket()
    s.settimeout(0.2)
    try:
        s.connect(("203.0.113.10", port))
    except OSError:
        pass
    finally:
        s.close()
PY
sleep 4

echo "=== low-confidence Suricata event ==="
psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
  "select event_id, source, confidence, decision_route, analysis_status, label, attack_type from security_events where source='suricata' and event_type='ids_alert' order by event_time desc limit 5;" \
  | tee "$EVID/routing-suricata-events.txt"

echo "=== Zeek high-confidence behaviour ==="
psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
  "select event_id, source, confidence, decision_route, analysis_status, label, attack_type from security_events where source='zeek' and event_type='behavior_anomaly' order by event_time desc limit 5;" \
  | tee "$EVID/routing-zeek-events.txt"

echo "=== queue ==="
psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
  "select analysis_id, event_id, source, confidence, status from analysis_requests order by created_at desc limit 5;" \
  | tee "$EVID/routing-analysis-requests.txt"

echo "=== policies ==="
psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
  "select policy_id, source, action, state, confidence, evidence_event_id from policies order by created_at desc limit 5;" \
  | tee "$EVID/routing-policies.txt"

echo "=== forwarding after high-confidence Zeek policy ==="
curl_code=$(ip netns exec p3cli timeout 5 curl -sS -o /dev/null -w '%{http_code}' http://203.0.113.10/ 2>/dev/null || true)
echo "post_scan_curl=${curl_code:-FAIL}" | tee "$EVID/routing-post-scan.txt"

echo "=== executor status ==="
cat /var/log/phase3-lab/executor-status.json 2>/dev/null | tee "$EVID/routing-executor-status.txt" || true
