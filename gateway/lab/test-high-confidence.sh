#!/usr/bin/env bash
set -u
REPO=/mnt/d/Code_WorkSpace/llm-powered-firewall
EVID="$REPO/docs/evidence/phase4"
mkdir -p "$EVID"
BEFORE=$(wc -l < /var/log/phase3-lab/inet-http.log 2>/dev/null || echo 0)
NORMAL=$(ip netns exec p3cli timeout 6 curl -sS -o /dev/null -w '%{http_code}' http://203.0.113.10/ 2>/dev/null || true)
ATTACK=$(ip netns exec p3cli timeout 6 curl -sS -o /dev/null -w '%{http_code}' \
  'http://203.0.113.10/?id=1%20UNION%20SELECT' 2>/dev/null || true)
AFTER=$(wc -l < /var/log/phase3-lab/inet-http.log 2>/dev/null || echo 0)
sleep 1
{
  echo "normal_http=${NORMAL:-FAIL}"
  echo "sqli_http=${ATTACK:-FAIL}"
  echo "target_log_lines_before=$BEFORE"
  echo "target_log_lines_after=$AFTER"
  echo "target_sqli_hits=$(grep -c 'UNION' /var/log/phase3-lab/inet-http.log 2>/dev/null || true)"
  echo "=== Suricata rules loaded ==="
  grep -E "rule files processed|rules successfully loaded|rules failed" /var/log/phase3-lab/suricata/suricata.log | tail -n 3
  echo "=== EVE SQLi alerts ==="
  python3 - <<'PY'
import json
path='/var/log/phase3-lab/suricata/eve.json'
for line in open(path, errors='replace'):
    try:
        row=json.loads(line)
    except Exception:
        continue
    if row.get('event_type')=='alert' and str((row.get('alert') or {}).get('signature_id')) in {'9000102','9000104','9000105','9000106','9000108'}:
        alert=row.get('alert') or {}
        print(row.get('timestamp'), alert.get('signature_id'), alert.get('signature'), 'action='+str(alert.get('action')), 'flow='+str(row.get('flow_id')))
PY
  echo "=== ips stats ==="
  python3 - <<'PY'
import json
last=None
for line in open('/var/log/phase3-lab/suricata/eve.json', errors='replace'):
    try:
        row=json.loads(line)
    except Exception:
        continue
    if row.get('event_type')=='stats':
        last=row
if last:
    stats=last.get('stats') or {}
    print(json.dumps({'ips': stats.get('ips')}, ensure_ascii=False))
PY
} | tee "$EVID/high-confidence-suricata.txt"
