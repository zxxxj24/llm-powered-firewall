select event_id, source, confidence, decision_route, analysis_status, label, attack_type
from security_events
where source = 'zeek'
order by event_time desc
limit 5;

select policy_id, source, state, confidence, evidence_event_id
from policies
order by created_at desc
limit 5;

select analysis_id, event_id, source, confidence, status
from analysis_requests
order by created_at desc
limit 5;
