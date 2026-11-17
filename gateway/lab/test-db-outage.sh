#!/usr/bin/env bash
set -euo pipefail
export PGPASSWORD=phase3-lab-password
DB=llm_firewall_phase3
before=$(psql -h 127.0.0.1 -U firewall -d "$DB" -tAc "select count(*) from security_events")
echo "events_before=$before"
echo "=== stop PostgreSQL ==="
pg_ctlcluster 16 main stop -m fast
sleep 2
pg_isready -h 127.0.0.1 -p 5432 || true
echo "=== forwarding while DB is down ==="
code=$(ip netns exec p3cli timeout 6 curl -sS -o /dev/null -w '%{http_code}' "http://203.0.113.10/dboutage-test" 2>/dev/null || true)
echo "db_down_curl=${code:-FAIL}"
sleep 3
echo "=== spool files ==="
ls -1 /var/lib/phase3-lab/event-spool 2>/dev/null | wc -l
ls -1 /var/lib/phase3-lab/event-spool 2>/dev/null | tail -n 3
echo "=== restart PostgreSQL ==="
pg_ctlcluster 16 main start
for _ in $(seq 1 30); do
  pg_isready -h 127.0.0.1 -p 5432 >/dev/null 2>&1 && break
  sleep 1
done
sleep 5
after=$(psql -h 127.0.0.1 -U firewall -d "$DB" -tAc "select count(*) from security_events")
echo "events_after=$after"
echo "spool_after=$(ls -1 /var/lib/phase3-lab/event-spool 2>/dev/null | wc -l)"
echo "=== forwarding after DB restart ==="
code=$(ip netns exec p3cli timeout 6 curl -sS -o /dev/null -w '%{http_code}' http://203.0.113.10/ 2>/dev/null || true)
echo "db_up_curl=${code:-FAIL}"
