#!/usr/bin/env bash
set -u
REPO=/mnt/d/Code_WorkSpace/llm-powered-firewall
EVID="$REPO/docs/evidence/phase4"
DB=llm_firewall_phase3
mkdir -p "$EVID"
export PGPASSWORD=phase3-lab-password

ip netns exec p3cli python3 - <<'PY'
import socket
for port in range(20100, 20125):
    s = socket.socket()
    s.settimeout(0.2)
    try:
        s.connect(("203.0.113.10", port))
    except OSError:
        pass
    finally:
        s.close()
PY

active=""
for _ in $(seq 1 30); do
  active=$(psql -h 127.0.0.1 -U firewall -d "$DB" -tAc \
    "select policy_id from policies where source='zeek' and state='active' order by created_at desc limit 1;")
  [[ -n "$active" ]] && break
  sleep 0.5
done
code=$(ip netns exec p3cli timeout 5 curl -sS -o /dev/null -w '%{http_code}' http://203.0.113.10/ 2>/dev/null || true)
{
  echo "active_policy_id=${active:-none}"
  echo "post_policy_curl=${code:-FAIL}"
  echo "=== policy ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
    "select policy_id,source,action,state,confidence,evidence_event_id,ttl_seconds from policies where source='zeek' order by created_at desc limit 3;"
  echo "=== zeek event ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
    "select event_id,source,confidence,decision_route,analysis_status,attack_type from security_events where source='zeek' and event_type='behavior_anomaly' order by event_time desc limit 3;"
  echo "=== dataset ==="
  suricatasc -c 'dataset-lookup phase3_blocked ip 10.10.1.2' /var/run/suricata/suricata-command.socket 2>&1 || true
} | tee "$EVID/zeek-high-block.txt"
