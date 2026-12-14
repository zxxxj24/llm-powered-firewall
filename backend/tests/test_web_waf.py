import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from sqlalchemy import func, select

from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.models.service_control import ServiceControl
from backend.models.web_waf import WebWafTransaction
from backend.policy.service_controls import record_handled_request
from backend.policy.web_evidence import review_evidence
from backend.policy.web_review import claim_one, prepare
from backend.realtime.web_waf import parse_audit, read_operator_http_audit, store_batch
from backend.schemas.service_controls import HandledObservation

SERVICE = "web-test"
AUDIT_FIXTURE = Path(__file__).parent / "fixtures" / "phase2" / "coraza_audit.jsonl"


def audit(index, request_id=None):
    record = json.loads(AUDIT_FIXTURE.read_text(encoding="utf-8").splitlines()[index])
    if request_id is not None:
        record["transaction"]["request"]["headers"]["x-request-id"] = [str(request_id)]
    return record


def test_completed_audit_omits_empty_messages_but_malformed_audit_is_unknown():
    request_id = uuid4()
    record = audit(0, request_id)
    parsed = parse_audit(json.dumps(record))
    assert parsed.complete and parsed.rule_ids == []
    assert parsed.request_id == request_id
    record["messages"] = [{"error_message": "missing rule identity"}]
    record["transaction"]["request"]["headers"]["X-Request-Id"] = [str(uuid4())]
    parsed = parse_audit(json.dumps(record))
    assert not parsed.complete and parsed.request_id is None


def test_unattributed_rejection_records_service_alert_once(db):
    record = audit(1)
    transaction = parse_audit(json.dumps(record))
    store_batch(db, SERVICE, [transaction, transaction])
    store_batch(db, SERVICE, [transaction])

    stored = db.scalar(select(WebWafTransaction))
    event = db.scalar(select(SecurityEvent))
    assert stored.coraza_transaction_id == event.coraza_transaction_id == record["transaction"]["id"]
    assert stored.interrupted and stored.complete and stored.rule_ids == [942100, 949110]
    assert event.attack_type == "sql_injection"
    assert stored.request_id is None
    assert event.normalized_data == {
        "scope": "service", "service_id": SERVICE, "rule_ids": [942100, 949110],
        "request_id": None, "audit_complete": True,
    }
    assert event.src_ip is None and event.decision_route == "record" and event.analysis_status == "not_required"
    assert db.scalar(select(func.count()).select_from(SecurityEvent)) == 1
    assert db.scalar(select(func.count()).select_from(AnalysisRequest)) == 0
    assert db.scalar(select(func.count()).select_from(ServiceControl)) == 0


def test_lab_target_replay_updates_only_operator_evidence(db):
    request_id = uuid4()
    row = audit(0, request_id)
    request = row["transaction"]["request"]
    request.update(method="GET", uri="/lab/resource/one?discard=this", protocol="HTTP/1.1", length=0)
    request["headers"].update({"connection": ["close"], "cookie": ["private"], "authorization": ["private"],
                               "accept-encoding": ["gzip,\nidentity"]})
    original = parse_audit(json.dumps(row))
    captured = parse_audit(json.dumps(row), retain_lab_target=True)
    assert original.request_path is None and original.request_method is None
    assert original.request_excerpt is None
    assert captured.request_path == "/lab/resource/one" and captured.request_method == "GET"
    assert captured.request_excerpt == {
        "protocol": "HTTP/1.1", "headers": {"x-request-id": [str(request_id)], "connection": ["close"]},
        "body_bytes": 0, "query_omitted": True,
    }
    row["transaction"]["request"]["uri"] = "/other/resource/private"
    assert parse_audit(json.dumps(row), retain_lab_target=True).request_path is None
    store_batch(db, SERVICE, [original])
    store_batch(db, SERVICE, [captured])
    stored = db.get(WebWafTransaction, (SERVICE, captured.coraza_transaction_id))
    assert stored.request_path == captured.request_path and stored.request_method == "GET"
    assert stored.request_excerpt == captured.request_excerpt
    assert stored.complete == original.complete and stored.rule_ids == original.rule_ids


def test_operator_archive_binds_original_http_to_the_stored_request(tmp_path):
    request_id = uuid4()
    row = audit(0, request_id)
    tx = row["transaction"]
    tx["request"]["uri"] = "/lab/resource/one?reference=fixture"
    tx["request"]["headers"]["user-agent"] = ["Example Lab Client"]
    tx["request"]["headers"]["cookie"] = ["fixture=lab-only"]
    tx["response"] = {"status": 200, "body": "fixture response"}
    path = tmp_path / "audit.log"
    path.write_text(json.dumps(row) + "\n", encoding="utf-8")
    normalized = parse_audit(json.dumps(row))
    options = (str(path), request_id, normalized.coraza_transaction_id, normalized.observed_at)
    evidence = read_operator_http_audit(*options)
    assert evidence.request == tx["request"] and evidence.response == tx["response"]
    assert read_operator_http_audit(str(path), uuid4(), *options[2:]) is None
    assert read_operator_http_audit(*options[:3], normalized.observed_at + timedelta(seconds=1)) is None
    assert normalized.request_excerpt is None


def test_summary_joins_only_scoped_audit_and_freezes_unknown_coverage(db):
    ids = [uuid4() for _ in range(4)]
    clean = parse_audit(json.dumps(audit(0, ids[0])))
    matched = parse_audit(json.dumps(audit(2, ids[1])))
    incomplete = replace(clean, coraza_transaction_id="partial", request_id=ids[2], complete=False)
    other_service = replace(clean, coraza_transaction_id="other-service", request_id=ids[3])
    store_batch(db, SERVICE, [clean, matched, incomplete])
    store_batch(db, "other-service", [other_service])

    session_id = uuid4()
    now = datetime.now(timezone.utc)
    for path, request_id in enumerate(ids):
        record_handled_request(
            db, SERVICE, HandledObservation(
                observation_id=uuid4(), request_id=request_id, session_id=session_id,
                handled_at=now - timedelta(milliseconds=200 - path), status_code=404, path_key=f"{path:064x}",
            ), 600, review_mode="shadow", deterministic_limits=False,
        )
    lease = claim_one(db, SERVICE)
    summary = prepare(db, lease, SERVICE)
    assert summary.schema_version == "context-v3" and summary.waf_coverage == "partial"
    assert (summary.waf_no_match_count, summary.waf_matched_count, summary.waf_unknown_count) == (1, 1, 2)
    assert summary.waf_rule_ids == [900001]
    payload = summary.model_dump_json()
    assert all(str(value) not in payload for value in [*ids, session_id, clean.coraza_transaction_id])
    before = review_evidence(db, SERVICE, lease.analysis_id)
    missing, = [row for row in before.requests if row.request_id == ids[3]]
    assert missing.waf is None and missing.application[0].resource_ref is not None
    db.rollback()

    store_batch(db, SERVICE, [other_service])
    assert prepare(db, lease, SERVICE).digest() == summary.digest()
    fields = db.get(AnalysisRequest, lease.analysis_id).evidence_snapshot
    assert fields["waf_rule_ids"]["request_ids"] == [str(ids[1])]
    assert set(fields["waf_unknown_count"]["request_ids"]) == {str(ids[2]), str(ids[3])}
    evidence = review_evidence(db, SERVICE, lease.analysis_id)
    assert evidence.referenced_requests == 4
    assert {row.request_id for row in evidence.requests} == set(ids)
    assert all(row.operator_http_audit is None for row in evidence.requests)
    received, = [row for row in evidence.requests if row.request_id == ids[3]]
    assert received.waf.coraza_transaction_id == other_service.coraza_transaction_id
