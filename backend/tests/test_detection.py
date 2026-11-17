from __future__ import annotations

import shutil
import json
import uuid
from pathlib import Path

import pytest

from backend.core.exceptions import AppError
from backend.detection.adapters import (
    build_coraza_event,
    build_suricata_alert_event,
    build_suricata_telemetry_event,
    parse_coraza,
    parse_suricata,
    parse_zeek,
    resolve_coraza_client_ip,
)
from backend.detection.samples import resolve_sample
from backend.models.detection_task import DetectionTask

FIXTURES = Path(__file__).parent / "fixtures" / "phase2"


def _copy(source: Path, target: Path) -> None:
    target.write_bytes(source.read_bytes())


def test_suricata_adapter_uses_real_eve_fixture(tmp_path: Path) -> None:
    _copy(FIXTURES / "suricata_eve.json", tmp_path / "eve.json")
    result = parse_suricata(tmp_path, str(uuid.uuid4()))

    assert result.alert_count == 3
    assert result.event_counts["alert"] == 3
    assert result.event_counts["flow"] == 2
    assert result.parse_errors == []
    alerts = [event for event in result.events if event.event_type == "ids_alert"]
    assert len(alerts) == 3
    for event in alerts:
        assert event.source == "suricata"
        assert event.label == "attack"
        assert event.event_time.tzinfo is not None
        assert event.dst_ip
        assert event.suricata_flow_id == event.flow_id
        assert event.raw_data["raw_file"] == "eve.json"
        assert event.raw_data["record"]["event_type"] == "alert"
    flows = [event for event in result.events if event.event_type == "network_flow"]
    assert len(flows) == 2
    assert all(event.decision_route == "record" for event in flows)


def test_suricata_telemetry_fields_are_structured() -> None:
    base = {
        "timestamp": "2026-11-15T01:00:00.000000+0000",
        "flow_id": 123,
        "pcap_cnt": 7,
        "src_ip": "10.0.0.2",
        "src_port": 12345,
        "dest_ip": "203.0.113.10",
        "dest_port": 80,
        "proto": "TCP",
        "direction": "to_server",
    }
    flow = build_suricata_telemetry_event(
        {**base, "event_type": "flow", "app_proto": "http", "flow": {"state": "closed", "pkts_toserver": 2}},
        0,
        "e1",
    )
    assert flow is not None
    assert flow.event_type == "network_flow"
    assert flow.suricata_flow_id == "123"
    assert flow.normalized_data["flow_state"] == "closed"

    dns = build_suricata_telemetry_event(
        {
            **base,
            "event_type": "dns",
            "proto": "UDP",
            "dest_port": 53,
            "dns": {"type": "query", "rrname": "example.test", "rrtype": "A"},
        },
        1,
        "e2",
    )
    assert dns is not None
    assert dns.normalized_data["query"] == "example.test"

    http = build_suricata_telemetry_event(
        {
            **base,
            "event_type": "http",
            "http": {"http_method": "GET", "hostname": "example.test", "url": "/x", "status": 200},
        },
        2,
        "e3",
    )
    assert http is not None
    assert http.normalized_data["method"] == "GET"

    tls = build_suricata_telemetry_event(
        {
            **base,
            "event_type": "tls",
            "dest_port": 443,
            "tls": {"sni": "example.test", "version": "TLS 1.3"},
        },
        3,
        "e4",
    )
    assert tls is not None
    assert tls.normalized_data["sni"] == "example.test"
    assert tls.normalized_data["version"] == "TLS 1.3"

    assert build_suricata_telemetry_event({**base, "event_type": "stats"}, 4, "e5") is None


def test_zeek_adapter_is_telemetry_not_attack(tmp_path: Path) -> None:
    for name in ("conn.log", "dns.log", "http.log", "ssl.log"):
        _copy(FIXTURES / f"zeek_{name.replace('.log', '.jsonl')}", tmp_path / name)
    result = parse_zeek(tmp_path, str(uuid.uuid4()))

    assert result.alert_count == 0
    assert result.event_counts == {"conn.log": 2, "dns.log": 2, "http.log": 2, "ssl.log": 1}
    assert result.parse_errors == []
    assert len(result.events) == 7
    for event in result.events:
        assert event.source == "zeek"
        assert event.label == "unknown"
        assert event.severity == 0
        assert event.attack_type is None
        assert event.zeek_uid
        assert event.flow_id is None
        assert event.raw_data["raw_file"] in {"conn.log", "dns.log", "http.log", "ssl.log"}
    http_events = [event for event in result.events if event.event_type == "http_request"]
    assert http_events and http_events[0].protocol == "TCP"
    tls_events = [event for event in result.events if event.event_type == "tls_session"]
    assert len(tls_events) == 1
    assert tls_events[0].normalized_data["sni"] == "phase2.example"
    assert tls_events[0].normalized_data["version"] == "TLSv13"


def test_coraza_adapter_preserves_rules_and_outcomes(tmp_path: Path) -> None:
    _copy(FIXTURES / "coraza_audit.jsonl", tmp_path / "audit.log")
    result = parse_coraza(tmp_path, str(uuid.uuid4()), 403, "GET", "/")

    assert len(result.events) == 3
    labels = [event.label for event in result.events]
    assert labels == ["normal", "attack", "attack"]
    assert result.alert_count == 2

    sql_event = result.events[1]
    assert sql_event.attack_type == "sql_injection"
    assert sql_event.normalized_data["outcome"] == "blocked"
    assert "942100" in sql_event.normalized_data["rule_ids"]
    assert sql_event.coraza_transaction_id
    assert sql_event.flow_id is None
    assert sql_event.raw_data["raw_file"] == "audit.log"

    normal_event = result.events[0]
    assert normal_event.normalized_data["http_status"] == 200

    alert_event = result.events[2]
    assert alert_event.attack_type == "waf_rule_match"
    assert "900001" in alert_event.normalized_data["rule_ids"]


def test_coraza_uses_host_fields_and_only_trusted_forwarded_ip() -> None:
    transaction = {
        "id": "tx-1",
        "unix_timestamp": 1794735875747188005,
        "client_ip": "172.22.0.7",
        "client_port": 1234,
        "host_ip": "203.0.113.10",
        "host_port": 8080,
        "request": {
            "method": "GET",
            "uri": "/x",
            "headers": {"host": ["example.test"], "x-forwarded-for": ["198.51.100.9, 172.22.0.7"]},
            "length": 0,
        },
        "response": {"status": 403, "headers": {}, "body": ""},
    }
    record = {"transaction": transaction, "messages": []}

    direct = build_coraza_event(record, 0, "e1", 403, "GET", "/x")
    assert direct.src_ip == "172.22.0.7"
    assert direct.dst_ip == "203.0.113.10"
    assert direct.dst_port == 8080
    assert direct.coraza_transaction_id == "tx-1"
    assert direct.normalized_data["client_ip_source"] == "direct_peer"

    trusted = build_coraza_event(
        record,
        0,
        "e2",
        403,
        "GET",
        "/x",
        trusted_proxies=["172.22.0.0/16"],
    )
    assert trusted.src_ip == "198.51.100.9"
    assert trusted.normalized_data["client_ip_source"] == "trusted_proxy"
    assert trusted.normalized_data["forwarded_for"].startswith("198.51.100.9")

    assert resolve_coraza_client_ip(transaction, ["172.22.0.0/16"])[0] == "198.51.100.9"


def test_coraza_missing_status_is_unknown_not_fabricated() -> None:
    record = {
        "transaction": {
            "id": "tx-2",
            "unix_timestamp": 1794735875747188005,
            "client_ip": "172.22.0.7",
            "request": {"method": "GET", "uri": "/", "headers": {}},
            "response": {"status": 0, "headers": {}, "body": ""},
            "is_interrupted": True,
        },
        "messages": [{"error_message": '[id "942100"]'}],
    }
    event = build_coraza_event(record, 0, "e3", None, "GET", "/")
    assert event.normalized_data["http_status"] is None
    assert event.normalized_data["http_status_known"] is False
    assert event.verdict == "rejected"


def test_event_ids_are_scoped_to_task(tmp_path: Path) -> None:
    _copy(FIXTURES / "suricata_eve.json", tmp_path / "eve.json")
    first = parse_suricata(tmp_path, "11111111-1111-4111-8111-111111111111")
    second = parse_suricata(tmp_path, "22222222-2222-4222-8222-222222222222")
    first_ids = {event.event_id for event in first.events}
    second_ids = {event.event_id for event in second.events}
    assert first_ids
    assert first_ids.isdisjoint(second_ids)
    assert all(event.event_id.startswith("suricata:") for event in first.events)


def test_suricata_adapter_keeps_malformed_line_error(tmp_path: Path) -> None:
    valid = {
        "timestamp": "2026-11-15T01:00:00.000000+0000",
        "event_type": "alert",
        "src_ip": "192.0.2.10",
        "dest_ip": "198.51.100.20",
        "src_port": 12345,
        "dest_port": 80,
        "proto": "TCP",
        "alert": {"signature": "PHASE2 test", "severity": 1, "category": "test"},
    }
    (tmp_path / "eve.json").write_text(
        json.dumps(valid) + "\nnot-json\n",
        encoding="utf-8",
    )
    result = parse_suricata(tmp_path, str(uuid.uuid4()))
    assert result.alert_count == 1
    assert result.raw_event_count == 1
    assert result.parse_errors and "eve.json:2" in result.parse_errors[0]


def test_sample_path_rejects_traversal() -> None:
    with pytest.raises(AppError):
        resolve_sample("../phase2_mixed.pcap")
    with pytest.raises(AppError):
        resolve_sample("subdir/phase2_mixed.pcap")
    with pytest.raises(AppError):
        resolve_sample("phase2_mixed.txt")


def test_sample_rejects_invalid_pcap_magic() -> None:
    bad = Path("data/test_samples/__pytest_invalid.pcap")
    bad.write_bytes(b"not-a-real-pcap" * 4)
    try:
        with pytest.raises(AppError):
            resolve_sample(bad.name)
    finally:
        bad.unlink(missing_ok=True)


def test_task_logs_are_bounded_and_path_safe(client, db) -> None:
    task_id = uuid.uuid4()
    task = DetectionTask(
        task_id=task_id,
        engine="suricata",
        input_type="pcap",
        input_reference="phase2_mixed.pcap",
        status="succeeded",
        raw_output_path=f"raw/suricata/{task_id}",
        parsed_event_count=1,
        alert_count=1,
    )
    db.add(task)
    db.commit()
    task_dir = Path("data") / "raw" / "suricata" / str(task_id)
    task_dir.mkdir(parents=True)
    try:
        (task_dir / "eve.json").write_text('{"event_type":"alert"}\n', encoding="utf-8")
        response = client.get(f"/api/v1/detection/tasks/{task_id}/logs?limit=5")
        assert response.status_code == 200
        body = response.json()
        assert body["file"] == "eve.json"
        assert body["content"] == '{"eve'
        assert body["truncated"] is True
        assert body["limit"] == 5

        blocked = client.get(f"/api/v1/detection/tasks/{task_id}/logs?file=../../.env")
        assert blocked.status_code == 400
        assert blocked.json()["error"]["code"] == "invalid_log_file"
    finally:
        shutil.rmtree(task_dir, ignore_errors=True)


def test_create_pcap_task_without_running_engine(client, monkeypatch) -> None:
    monkeypatch.setattr("backend.api.v1.endpoints.detection.execute_task", lambda task_id: None)
    response = client.post(
        "/api/v1/detection/tasks",
        json={"engine": "suricata", "input_type": "pcap", "pcap_file": "phase2_mixed.pcap"},
    )
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "pending"
    assert body["engine"] == "suricata"
    assert body["raw_output_path"].startswith("raw/suricata/")

    listed = client.get("/api/v1/detection/tasks?limit=10")
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    detail = client.get(f"/api/v1/detection/tasks/{body['task_id']}")
    assert detail.status_code == 200
    assert detail.json()["task_id"] == body["task_id"]


def test_create_task_rejects_path_traversal_and_mismatched_engine(client) -> None:
    traversal = client.post(
        "/api/v1/detection/tasks",
        json={"engine": "suricata", "input_type": "pcap", "pcap_file": "../../.env"},
    )
    assert traversal.status_code == 400
    assert traversal.json()["error"]["code"] == "invalid_sample"

    mismatch = client.post(
        "/api/v1/detection/tasks",
        json={"engine": "coraza", "input_type": "pcap", "pcap_file": "phase2_mixed.pcap"},
    )
    assert mismatch.status_code == 422


def test_create_http_task_without_running_engine(client, monkeypatch) -> None:
    from backend.detection import service as detection_service

    monkeypatch.setattr(detection_service, "execute_http_task", lambda task_id: None)
    response = client.post(
        "/api/v1/detection/tasks",
        json={
            "engine": "coraza",
            "input_type": "http",
            "http": {
                "method": "GET",
                "path": "/",
                "query": {"id": "1 AND 1=1"},
                "headers": {"X-Test": "phase2"},
                "cookies": {"session": "test"},
            },
        },
    )
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "pending"
    assert body["input_reference"] == "GET /"
    detection_service._HTTP_SPECS.pop(body["task_id"], None)


def test_engine_failure_marks_task_failed(db, monkeypatch) -> None:
    from backend.detection import service as detection_service
    from backend.detection.clients import EngineError

    task_id = uuid.uuid4()
    task = DetectionTask(
        task_id=task_id,
        engine="suricata",
        input_type="pcap",
        input_reference="phase2_mixed.pcap",
        status="pending",
        raw_output_path=f"raw/suricata/{task_id}",
    )
    db.add(task)
    db.commit()

    def broken_client(engine: str):
        raise EngineError("engine unavailable")

    monkeypatch.setattr(detection_service, "_client", broken_client)
    detection_service.execute_task(str(task_id))

    db.expire_all()
    failed = db.get(DetectionTask, task_id)
    assert failed is not None
    assert failed.status == "failed"
    assert "EngineError: engine unavailable" in (failed.error_message or "")
    assert failed.finished_at is not None


def test_suricata_alert_keeps_the_http_request_as_evidence() -> None:
    """An HTTP alert must carry the actual request, not just the signature name.

    Without it the analyst can only trust the rule label, which is how a clear
    SQLi degrades into a low-confidence 'suspicious'.
    """
    record = {
        "timestamp": "2026-11-17T12:00:00.000000+0800",
        "event_type": "alert",
        "flow_id": 12345,
        "src_ip": "198.51.100.20",
        "src_port": 51234,
        "dest_ip": "203.0.113.10",
        "dest_port": 80,
        "proto": "TCP",
        "alert": {
            "signature": "PHASE2 SQLi UNION SELECT",
            "signature_id": 9000102,
            "category": "Web Application Attack",
            "severity": 1,
            "action": "blocked",
        },
        "http": {
            "http_method": "GET",
            "hostname": "203.0.113.10",
            "url": "/item?id=1 UNION SELECT username,password FROM users--",
            "status": 0,
            "http_user_agent": "sqlmap/1.8",
            "http_content_type": "application/x-www-form-urlencoded",
        },
    }

    event = build_suricata_alert_event(record, 0, "suricata:test:http")
    assert event is not None
    http = event.normalized_data["http"]
    assert http["uri"].startswith("/item?id=1 UNION SELECT")
    assert http["method"] == "GET"
    assert http["user_agent"] == "sqlmap/1.8"


def test_suricata_alert_without_http_has_no_http_evidence() -> None:
    record = {
        "timestamp": "2026-11-17T12:00:00.000000+0800",
        "event_type": "alert",
        "src_ip": "198.51.100.20",
        "dest_ip": "203.0.113.10",
        "proto": "TCP",
        "alert": {"signature": "port scan", "signature_id": 9000101, "severity": 2},
    }

    event = build_suricata_alert_event(record, 0, "suricata:test:nohttp")
    assert event is not None
    assert event.normalized_data["http"] is None
