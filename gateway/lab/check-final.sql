select source, decision_route, analysis_status, count(*)
from security_events
group by 1, 2, 3
order by 1, 2, 3;

select event_id, source, confidence, decision_route, analysis_status, action, verdict, attack_type
from security_events
where decision_route = 'auto_block'
order by event_time desc
limit 5;

select event_id, source, confidence, decision_route, analysis_status, attack_type
from security_events
where decision_route = 'llm_review'
order by event_time desc
limit 5;

select count(*) as duplicate_event_ids
from (select event_id from security_events group by event_id having count(*) > 1) d;
