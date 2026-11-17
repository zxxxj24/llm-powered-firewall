#!/usr/bin/env bash
set -euo pipefail
export PGPASSWORD=phase3-lab-password
psql -h 127.0.0.1 -U firewall -d llm_firewall_phase3 -c \
  "select source, event_type, count(*) from security_events group by 1,2 order by 1,2;"
psql -h 127.0.0.1 -U firewall -d llm_firewall_phase3 -c \
  "select source, traffic_direction, count(*) from security_events group by 1,2 order by 1,2;"
psql -h 127.0.0.1 -U firewall -d llm_firewall_phase3 -c \
  "select policy_id, source, action, state, selector, expires_at from policies order by created_at desc limit 5;"
