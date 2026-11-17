select source,
       count(*) total,
       count(*) filter (where suricata_flow_id is not null) suricata_flow,
       count(*) filter (where zeek_uid is not null) zeek_uid,
       count(*) filter (where coraza_transaction_id is not null) coraza_tx,
       count(*) filter (where flow_id is not null) legacy_flow
from security_events
group by source
order by source;

select source, event_type, count(*)
from security_events
group by source, event_type
order by source, event_type;
