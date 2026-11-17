\pset pager off
select source, event_type, collector, ingress_interface, traffic_direction,
       action, verdict, flow_id is not null as has_flow,
       left(raw_ref, 60) as raw_ref
from security_events
order by event_time desc
limit 10;
