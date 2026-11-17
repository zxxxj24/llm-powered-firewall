#!/usr/bin/env bash
set -euo pipefail
cd /mnt/d/Code_WorkSpace/llm-powered-firewall
DB=llm_firewall_phase1
export DATABASE_URL="postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/$DB"
export PYTHONPATH=.
OUT=docs/evidence/phase1

echo '=== generated policy / event ==='
PGPASSWORD=phase3-lab-password psql -h 127.0.0.1 -U firewall -d "$DB" \
  -c "select policy_id,source,action,state,selector,evidence_event_id,ttl_seconds from policies;" \
  | tee "$OUT/policy_generated.txt"
PGPASSWORD=phase3-lab-password psql -h 127.0.0.1 -U firewall -d "$DB" \
  -c "select event_id,source,event_type,src_ip,dst_ip,label,severity from security_events;" \
  | tee "$OUT/policy_events.txt"

echo '=== whitelist test: reset and rerun with source whitelisted ==='
PGPASSWORD=phase3-lab-password psql -h 127.0.0.1 -U firewall -d "$DB" -c "delete from policy_enforcements; delete from policies; delete from security_events;" >/dev/null
rm -f /tmp/phase1-detector-state.json /tmp/phase1-detector-status.json /tmp/phase1-detector-audit.jsonl
POLICY_WHITELIST='127.0.0.0/8,198.51.100.23/32' \
  /opt/phase3-venv/bin/python gateway/policy_detector/detector.py \
  --config docs/evidence/phase1/offline_detector_config.json --once \
  | tee "$OUT/policy_whitelist_stats.txt"
PGPASSWORD=phase3-lab-password psql -h 127.0.0.1 -U firewall -d "$DB" \
  -tAc "select count(*) from policies;" | tee "$OUT/policy_whitelist_count.txt"

echo '=== restore generated policy for revoke/audit checks ==='
rm -f /tmp/phase1-detector-state.json /tmp/phase1-detector-status.json /tmp/phase1-detector-audit.jsonl
POLICY_WHITELIST='127.0.0.0/8' \
  /opt/phase3-venv/bin/python gateway/policy_detector/detector.py \
  --config docs/evidence/phase1/offline_detector_config.json --once \
  | tee "$OUT/policy_regenerated_stats.txt"
