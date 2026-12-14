from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from backend.core.config import get_settings
from backend.models.security_event import SecurityEvent


def _add_event(db, index: int, *, label: str = "normal", severity: int = 0) -> None:
    db.add(
        SecurityEvent(
            event_id=f"evt-list-{index:03d}",
            event_time=datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=index),
            source="pytest",
            event_type="network_flow",
            protocol="TCP",
            src_ip=f"192.0.2.{index % 250 + 1}",
            src_port=40000 + index,
            dst_ip="198.51.100.10",
            dst_port=443,
            direction="outbound",
            severity=severity,
            label=label,
            attack_type="xss" if label == "attack" else None,
            raw_data={"index": index},
        )
    )


def test_events_empty(client: TestClient) -> None:
    response = client.get("/api/v1/events")
    assert response.status_code == 200
    body = response.json()
    assert body["items"] == []
    assert body["total"] == 0
    assert body["pages"] == 0
    assert body["page"] == 1
    assert body["page_size"] == 20


def test_events_pagination(client: TestClient, db) -> None:
    for index in range(25):
        _add_event(db, index)
    db.commit()

    response = client.get("/api/v1/events", params={"page": 2, "page_size": 10})
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 25
    assert body["pages"] == 3
    assert body["page"] == 2
    assert len(body["items"]) == 10
    # Newest first: index 14 is the first item on page 2 (25..0 ordered desc).
    assert body["items"][0]["event_id"] == "evt-list-014"


def test_events_filters(client: TestClient, db) -> None:
    for index in range(5):
        _add_event(db, index, label="attack" if index % 2 == 0 else "normal", severity=8 if index % 2 == 0 else 0)
    db.commit()

    response = client.get("/api/v1/events", params={"label": "attack"})
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 3
    assert all(item["label"] == "attack" for item in body["items"])

    response = client.get("/api/v1/events", params={"severity_min": 8, "severity_max": 8})
    assert response.status_code == 200
    assert response.json()["total"] == 3


def test_events_detail_and_404(client: TestClient, db) -> None:
    _add_event(db, 1)
    db.commit()

    response = client.get("/api/v1/events/evt-list-001")
    assert response.status_code == 200
    body = response.json()
    assert body["event_id"] == "evt-list-001"
    assert body["raw_data"] == {"index": 1}

    missing = client.get("/api/v1/events/does-not-exist")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "event_not_found"


def test_investigation_separates_live_waf_rejection_from_offline_and_review(client, db, monkeypatch):
    service_id = "test-scope"
    monkeypatch.setattr(get_settings(), "service_control_service_id", service_id)
    request_id = uuid4()
    timestamp = datetime.now(timezone.utc)
    db.add_all([
        SecurityEvent(event_id="waf", event_time=timestamp, source="coraza", collector="web_waf",
                      event_type="waf_rejection", label="attack", severity=5, action="reject", verdict="rejected",
                      attack_type="sql_injection", normalized_data={"service_id": service_id, "request_id": str(request_id)}),
        SecurityEvent(event_id="offline", event_time=timestamp - timedelta(seconds=1), source="coraza", collector="offline",
                      event_type="http_request", label="attack", severity=5, action="block", verdict="rejected"),
        SecurityEvent(event_id="review", event_time=timestamp - timedelta(seconds=2), source="web_service",
                      event_type="behavior_anomaly", label="unknown", severity=3, action="alert", analysis_status="queued"),
    ])
    db.commit()

    rows = client.get("/api/v1/events").json()["items"]
    assert {r["event_id"]: r["disposition"] for r in rows} == {
        "waf": "waf_rejected", "offline": "offline_result", "review": "review_pending",
    }
    response = client.get("/api/v1/events/waf/investigation")
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["request_id"] == str(request_id)
    monkeypatch.setattr(get_settings(), "service_control_service_id", "different-service")
    assert client.get("/api/v1/events/waf/investigation").json()["request_id"] is None

    filtered = client.get("/api/v1/events", params={
        "attack_type": "_unclassified", "end_time": timestamp.isoformat(), "end_time_exclusive": True,
    }).json()
    assert [row["event_id"] for row in filtered["items"]] == ["offline"]


def test_src_ip_filter_is_parameterized(client: TestClient, db) -> None:
    _add_event(db, 1)
    db.commit()

    response = client.get("/api/v1/events", params={"src_ip": "' OR 1=1 --"})
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 0
    assert body["items"] == []


def test_events_validation_error_envelope(client: TestClient) -> None:
    response = client.get("/api/v1/events", params={"severity_min": 11})
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "validation_error"
    assert body["error"]["request_id"]


def test_events_dst_protocol_ports_and_native_id_filters(client: TestClient, db) -> None:
    db.add(
        SecurityEvent(
            event_id="evt-native-1",
            event_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
            source="suricata",
            event_type="network_flow",
            protocol="TCP",
            src_ip="192.0.2.10",
            src_port=40001,
            dst_ip="198.51.100.20",
            dst_port=443,
            direction="outbound",
            severity=0,
            label="unknown",
            suricata_flow_id="sf-1",
            zeek_uid="zu-1",
            coraza_transaction_id="ct-1",
            decision_route="record",
            analysis_status="not_required",
            raw_data={"raw_file": "x"},
        )
    )
    db.commit()

    for params, expected in (
        ({"dst_ip": "198.51.100.20"}, 1),
        ({"dst_ip": "203.0.113.99"}, 0),
        ({"src_port": 40001}, 1),
        ({"dst_port": 443}, 1),
        ({"protocol": "tcp"}, 1),
        ({"suricata_flow_id": "sf-1"}, 1),
        ({"zeek_uid": "zu-1"}, 1),
        ({"coraza_transaction_id": "ct-1"}, 1),
        ({"decision_route": "record"}, 1),
    ):
        response = client.get("/api/v1/events", params=params)
        assert response.status_code == 200, params
        assert response.json()["total"] == expected, params


def test_events_unknown_query_parameter_is_rejected(client: TestClient) -> None:
    response = client.get("/api/v1/events", params={"not_a_real_filter": "x"})
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "unsupported_query_parameter"


def test_event_evidence_available_and_missing(client: TestClient, db) -> None:
    raw_path = Path("data/raw/pytest/evidence.jsonl")
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    raw_path.write_text('{"event":"raw"}\n', encoding="utf-8")
    db.add(
        SecurityEvent(
            event_id="evt-evidence-1",
            event_time=datetime(2026, 1, 1, tzinfo=timezone.utc),
            source="pytest",
            event_type="ids_alert",
            severity=1,
            label="attack",
            raw_ref="raw/pytest/evidence.jsonl#L1",
            raw_data={"raw_file": "evidence.jsonl", "raw_record_index": 0},
        )
    )
    db.commit()
    try:
        response = client.get("/api/v1/events/evt-evidence-1/evidence")
        assert response.status_code == 200
        body = response.json()
        assert body["available"] is True
        assert "raw" in (body["content"] or "")

        raw_path.unlink()
        missing = client.get("/api/v1/events/evt-evidence-1/evidence")
        assert missing.status_code == 200
        body = missing.json()
        assert body["available"] is False
        assert "not found" in (body["reason"] or "")
    finally:
        raw_path.unlink(missing_ok=True)
