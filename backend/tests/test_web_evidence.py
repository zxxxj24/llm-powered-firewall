import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import select

from backend.models.service_control import ServiceControl, ServiceObservation
from backend.models.web_waf import WebIngressReceipt, WebWafTransaction
from backend.policy.web_evidence import control_evidence, register_comparison
from backend.realtime.web_waf import parse_ingress, store_ingress
from backend.schemas.web_evidence import ApprovalEvidence


def test_ingress_stream_keeps_only_caddy_receipt_and_is_idempotent(db):
    request_id = uuid4()
    record = {
        "logger": "http.log.access.log0", "request_id": str(request_id),
        "status": 429, "ts": datetime.now(timezone.utc).timestamp(), "request": {"headers": {"secret": "private"}},
    }
    receipt = parse_ingress(json.dumps(record))
    assert set(receipt) == {"request_id", "status_code", "returned_at", "response_bytes"}
    assert parse_ingress(json.dumps({**record, "logger": "http.handlers.waf"})) is None
    store_ingress(db, "web", [receipt, receipt])
    sized_receipt = parse_ingress(json.dumps({**record, "size": 53}))
    store_ingress(db, "web", [sized_receipt, sized_receipt])
    store_ingress(db, "web", [{**sized_receipt, "status_code": 503, "response_bytes": 99}])
    stored = db.scalars(select(WebIngressReceipt)).one()
    assert stored.request_id == request_id and stored.status_code == 429 and stored.response_bytes == 53


def test_approval_shows_frozen_counted_requests_with_context(db):
    service, subject = "web", uuid4()
    approved = datetime.now(timezone.utc)
    cutoff = approved - timedelta(seconds=10)

    def observation(seconds, **overrides):
        values = dict(service_id=service, session_id=subject, status_code=200, route_group="probe")
        return ServiceObservation(
            observation_id=uuid4(), request_id=uuid4(), handled_at=approved + timedelta(seconds=seconds),
            **(values | overrides),
        )

    older, anchor = observation(-2), observation(-1)
    outside_window, foreign, wrong_subject, not_success = (
        observation(-11), observation(-2, service_id="other"),
        observation(-2, session_id=uuid4()), observation(-2, status_code=429),
    )
    excluded = (outside_window, foreign, wrong_subject, not_success)
    with db.begin():
        db.add_all([older, anchor, observation(-3), *excluded])
        db.flush()
        approval = ApprovalEvidence(
            method="recent_session_successes", window_start=cutoff, checks=["success_threshold"],
            evidence_request_ids=[anchor.request_id, older.request_id, *(row.request_id for row in excluded)],
        )
        control = ServiceControl(
            service_id=service, session_id=subject, evidence_observation_id=anchor.observation_id,
            evidence_count=6, state="approved", approved_at=approved,
            expires_at=approved + timedelta(seconds=15), approval_evidence=approval.model_dump(mode="json"),
        )
        db.add_all([control,
                    WebIngressReceipt(service_id=service, request_id=anchor.request_id, status_code=200,
                                      returned_at=anchor.handled_at),
                    WebIngressReceipt(service_id="other", request_id=older.request_id, status_code=204,
                                      returned_at=older.handled_at),
                    WebWafTransaction(service_id=service, request_id=anchor.request_id,
                                      coraza_transaction_id="approval-waf", observed_at=anchor.handled_at,
                                      complete=True, interrupted=False, rule_ids=[])])

    evidence = control_evidence(db, control)
    assert evidence.behavior.status_counts == {200: 3, 429: 1}
    assert evidence.behavior.route_counts == {"probe": 4}
    assert evidence.behavior.request_count == 4 and evidence.behavior.waf_complete == 1
    assert evidence.behavior.peer_sessions == 1 and evidence.behavior.peer_5xx_sessions == 0
    samples = evidence.approval_samples
    assert [sample.request_id for sample in samples] == list(reversed(approval.evidence_request_ids))
    assert all(sample.application is None and sample.ingress is None for sample in samples[:-2])
    assert samples[-2].application.status_code == 200 and samples[-2].ingress is None
    trigger = samples[-1]
    assert trigger.is_anchor and trigger.application.trusted_session and trigger.application.route_group == "probe"
    assert trigger.application.status_code == trigger.ingress.status_code == 200
    assert trigger.waf_state == "no_match"


def test_control_requires_independent_status_and_scoped_normal_comparison(db):
    service, subject, peer = "web", uuid4(), uuid4()
    now = datetime.now(timezone.utc)
    approved = now - timedelta(seconds=15)
    limited = approved + timedelta(seconds=2)
    compared = approved + timedelta(seconds=3)
    revoked = approved + timedelta(seconds=5)
    restored = approved + timedelta(seconds=6)

    def observation(session, at, status, route="probe"):
        return ServiceObservation(
            observation_id=uuid4(), request_id=uuid4(), service_id=service, session_id=session,
            handled_at=at, status_code=status, route_group=route,
        )

    anchor = observation(subject, approved, 200)
    first = observation(subject, limited, 429)
    b = observation(peer, compared, 200)
    unrelated = observation(peer, compared, 200, route="another-route")
    a_restored = observation(subject, restored, 200)
    with db.begin():
        db.add_all([anchor, first, b, a_restored, unrelated])
        db.flush()
        control = ServiceControl(
            service_id=service, session_id=subject, evidence_observation_id=anchor.observation_id,
            evidence_count=6, state="revoked", approved_at=approved, loaded_at=approved,
            expires_at=now + timedelta(minutes=1), revoked_at=revoked, first_limited_at=limited,
            first_limited_request_id=first.request_id, restored_at=restored, restored_request_id=a_restored.request_id,
        )
        db.add(control)

    control_id, peer_id, mismatched_route_id, restored_id = (
        control.control_id, b.request_id, unrelated.request_id, a_restored.request_id
    )
    receipt_batch = [
        {"request_id": row.request_id, "status_code": row.status_code, "returned_at": row.handled_at}
        for row in (first, b, a_restored, unrelated)
    ]
    with db.begin():
        evidence = control_evidence(db, control)
        assert evidence.first_limit.state == evidence.recovery.state == "pending"
        assert evidence.comparison.state == "unrecorded"
        assert evidence.first_limit_waf == "missing"
        audit = WebWafTransaction(
            service_id=service, coraza_transaction_id="limit-waf", request_id=first.request_id,
            observed_at=limited, interrupted=False, complete=False, rule_ids=[],
        )
        db.add(audit)
    with pytest.raises(ValueError, match="not both verified"):
        register_comparison(db, service, control_id, peer_id)
    store_ingress(db, service, receipt_batch)
    with pytest.raises(ValueError, match="distinct trusted session"):
        register_comparison(db, service, control_id, restored_id)
    with pytest.raises(ValueError, match="matching route group"):
        register_comparison(db, service, control_id, mismatched_route_id)
    register_comparison(db, service, control_id, peer_id)
    with db.begin():
        evidence = control_evidence(db, control)
        assert evidence.first_limit.state == evidence.comparison.state == evidence.recovery.state == "confirmed"
        assert evidence.comparison.request_id == peer_id
        assert evidence.first_limit.route_group == evidence.comparison.route_group == evidence.recovery.route_group == "probe"
        assert evidence.first_limit_waf == "incomplete"
        audit.complete = True
        db.get(WebIngressReceipt, (service, restored_id)).status_code = 503
    evidence = control_evidence(db, control)
    assert evidence.recovery.state == "conflict"
    assert evidence.first_limit_waf == "no_match"
