select event_id,
       normalized_data->>'signature_id' as sid,
       normalized_data->>'signature' as sig,
       confidence,
       decision_route
from security_events
where decision_route = 'llm_review' and source = 'suricata'
order by event_time desc
limit 10;
