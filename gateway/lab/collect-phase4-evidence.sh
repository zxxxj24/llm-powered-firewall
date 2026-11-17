#!/usr/bin/env bash
set -u
REPO=/mnt/d/Code_WorkSpace/llm-powered-firewall
EVID="$REPO/docs/evidence/phase4"
DB=llm_firewall_phase3
mkdir -p "$EVID"
export PGPASSWORD=phase3-lab-password

curl_code=$(ip netns exec p3cli timeout 5 curl -sS -o /dev/null -w '%{http_code}' http://203.0.113.10/ 2>/dev/null || true)
{
  echo "=== forwarding after high-confidence Zeek policy ==="
  echo "post_policy_curl=${curl_code:-FAIL}"
  echo "=== dataset lookup ==="
  suricatasc -c 'dataset-lookup phase3_blocked ip 10.10.1.2' /var/run/suricata/suricata-command.socket 2>&1 || true
  echo "=== event routing counts ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
    "select source, decision_route, analysis_status, count(*) from security_events group by 1,2,3 order by 1,2,3;"
  echo "=== high/low samples ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
    "select event_id, source, confidence, decision_route, analysis_status, attack_type from security_events where decision_route in ('auto_block','llm_review') order by event_time desc limit 10;"
  echo "=== policies ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
    "select policy_id, source, action, state, confidence, evidence_event_id from policies order by created_at desc limit 5;"
  echo "=== analysis queue ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -P pager=off -c \
    "select analysis_id, event_id, source, confidence, status from analysis_requests order by created_at desc limit 10;"
  echo "=== duplicate event ids ==="
  psql -h 127.0.0.1 -U firewall -d "$DB" -tAc \
    "select count(*) from (select event_id from security_events group by event_id having count(*) > 1) d;"
} | tee "$EVID/phase4-routing-and-block.txt"
