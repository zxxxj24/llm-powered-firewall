#!/usr/bin/env bash
set -euo pipefail
cd /mnt/d/Code_WorkSpace/llm-powered-firewall
rm -f /tmp/phase1-detector-state.json /tmp/phase1-detector-status.json /tmp/phase1-detector-audit.jsonl
export DATABASE_URL='postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/llm_firewall_phase1'
export PYTHONPATH=.
export POLICY_WHITELIST='127.0.0.0/8'
/opt/phase3-venv/bin/python gateway/policy_detector/detector.py \
  --config docs/evidence/phase1/offline_detector_config.json --once
echo '--- policies ---'
PGPASSWORD=phase3-lab-password psql -h 127.0.0.1 -U firewall -d llm_firewall_phase1 \
  -c "select policy_id,source,action,state,selector,evidence_event_id,ttl_seconds from policies;"
echo '--- events ---'
PGPASSWORD=phase3-lab-password psql -h 127.0.0.1 -U firewall -d llm_firewall_phase1 \
  -c "select event_id,source,event_type,src_ip,dst_ip,label,severity from security_events;"
