from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from backend.realtime.records import (
    EventMeta,
    coraza_event,
    event_id_for,
    suricata_event,
    zeek_event,
    zeek_traffic_direction,
)
from backend.realtime.spool import Spool, event_to_row, row_from_json, row_to_json
from backend.models.security_event import SecurityEvent

FIXTURES = Path(__file__).parent / "fixtures" / "phase2"


def _meta() -> EventMeta:
    return EventMeta(
        collector="realtime",
        ingest_time=datetime(2026, 11, 16, 12, 0, tzinfo=timezone.utc),
        ingress_interface="lan0",
        traffic_direction="lan_to_wan",
        raw_ref="test#L1",
    )


def test_realtime_event_id_is_deterministic() -> None:
    first = event_id_for("suricata", "eve.json", 42, '{"x":1}')
    second = event_id_for("suricata", "eve.json", 42, '{"x":1}')
    other = event_id_for("suricata", "eve.json", 43, '{"x":1}')
    assert first == second
    assert first != other
    assert first.startswith("rt:suricata:")


def test_suricata_alert_maps_inline_verdict_and_metadata() -> None:
    record = json.loads((FIXTURES / "suricata_eve.json").read_text(encoding="utf-8").splitlines()[6])
    event = suricata_event(
        record,
        offset=100,
        raw_line="x",
        file_key="eve.json",
        index=6,
        meta=_meta(),
    )
    assert event is not None
    assert event.source == "suricata"
    assert event.event_type == "ids_alert"
    assert event.action == "alert"
    assert event.verdict == "accepted"
    assert event.collector == "realtime"
    assert event.ingress_interface == "lan0"
    assert event.traffic_direction == "lan_to_wan"
    assert event.raw_ref == "test#L1"
    assert event.flow_id


def test_suricata_drop_action_becomes_block_dropped() -> None:
    record = {
        "timestamp": "2026-11-16T12:00:00.000000+0000",
        "event_type": "alert",
        "src_ip": "10.0.0.2",
        "dest_ip": "203.0.113.10",
        "proto": "TCP",
        "alert": {"action": "blocked", "signature": "PHASE3 dynamic", "severity": 1},
        "flow_id": 1,
    }
    event = suricata_event(
        record, offset=1, raw_line="x", file_key="eve.json", index=0, meta=_meta()
    )
    assert event is not None
    assert event.action == "block"
    assert event.verdict == "dropped"


def test_suricata_flow_is_ingested_only_when_enabled() -> None:
    record = json.loads((FIXTURES / "suricata_eve.json").read_text(encoding="utf-8").splitlines()[0])
    disabled = suricata_event(
        record, offset=1, raw_line="x", file_key="eve.json", index=0, meta=_meta()
    )
    assert disabled is None
    enabled = suricata_event(
        record,
        offset=1,
        raw_line="x",
        file_key="eve.json",
        index=0,
        meta=_meta(),
        ingest_flow=True,
    )
    assert enabled is not None
    assert enabled.event_type == "network_flow"
    assert enabled.action == "observe"


def test_zeek_direction_uses_configured_local_networks() -> None:
    outbound = {
        "id.orig_h": "10.0.0.2",
        "id.resp_h": "203.0.113.10",
        "local_orig": True,
        "local_resp": True,
    }
    inbound = {
        "id.orig_h": "203.0.113.10",
        "id.resp_h": "10.0.0.10",
        "local_orig": True,
        "local_resp": True,
    }
    assert zeek_traffic_direction(outbound, ["10.0.0.0/8"]) == "lan_to_wan"
    assert zeek_traffic_direction(inbound, ["10.0.0.0/8"]) == "wan_to_lan"


def test_zeek_event_preserves_uid_and_is_not_attack() -> None:
    line = (FIXTURES / "zeek_conn.jsonl").read_text(encoding="utf-8").splitlines()[0]
    record = json.loads(line)
    event = zeek_event(
        record,
        filename="conn.log",
        offset=10,
        raw_line=line,
        file_key="zeek-conn",
        index=0,
        meta=_meta(),
    )
    assert event.source == "zeek"
    assert event.event_type == "network_connection"
    assert event.label == "unknown"
    assert event.action == "observe"
    assert event.verdict == "unknown"
    assert event.zeek_uid == record.get("uid")
    assert event.flow_id is None


def test_coraza_realtime_event_keeps_outcome_and_rules() -> None:
    line = (FIXTURES / "coraza_audit.jsonl").read_text(encoding="utf-8").splitlines()[1]
    record = json.loads(line)
    event = coraza_event(
        record,
        offset=20,
        raw_line=line,
        file_key="coraza",
        index=1,
        meta=EventMeta(
            collector="realtime",
            ingest_time=datetime(2026, 11, 16, 12, 0, tzinfo=timezone.utc),
            ingress_interface="coraza",
            traffic_direction="wan_to_lan",
        ),
    )
    assert event.source == "coraza"
    assert event.event_type == "http_request"
    assert event.normalized_data["outcome"] == "blocked"
    assert event.action == "block"
    assert event.verdict == "rejected"


def test_spool_round_trip_preserves_uuid_and_datetime(tmp_path: Path) -> None:
    event = SecurityEvent(
        event_id="rt:test:1",
        event_time=datetime(2026, 11, 16, 12, 0, tzinfo=timezone.utc),
        source="test",
        event_type="network_flow",
        severity=0,
        label="unknown",
    )
    row = event_to_row(event)
    restored = row_from_json(row_to_json(row))
    assert restored["id"] == row["id"]
    assert restored["event_time"] == row["event_time"]
    spool = Spool(tmp_path)
    path = spool.append([row])
    assert path is not None and path.is_file()
    loaded = spool.read(path)
    assert loaded[0]["event_id"] == "rt:test:1"
    spool.remove(path)
    assert spool.count() == 0
