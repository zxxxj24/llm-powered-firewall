#!/usr/bin/env bash
set -euo pipefail
export PGPASSWORD=phase3-lab-password
psql -h 127.0.0.1 -U firewall -d llm_firewall_phase1 <<'SQL'
select source, count(*) from security_events group by source order by source;
select count(*) as total from security_events;
select event_id, source, event_type, label from security_events where source='zeek' and label is null limit 5;
SQL
