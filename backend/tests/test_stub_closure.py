"""Step 3: the stub closed loop.

    low-confidence event -> analysis queue -> StubLLMClient -> verdict
        -> policy centre -> approved policy -> executor feed

The stub is a test double.  Nothing here calls a real model, and every result is
labelled ``model="stub-llm"``.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select

from backend.llm.stub import STUB_MODEL, StubLLMClient
from backend.llm.worker import run_once
from backend.models.analysis import AnalysisRequest
from backend.models.policy import Policy
from backend.models.security_event import SecurityEvent
from backend.policy.analysis import queue_pending_analysis
from backend.policy.service import approved_policies, mark_applied, pending_policies


def _event(
    event_id: str = "evt:close:1",
    *,
    label: str = "attack",
    action: str = "block",
    src_ip: str = "10.0.0.2",
    confidence: float = 0.60,
) -> SecurityEvent:
    return SecurityEvent(
        event_id=event_id,
        event_time=datetime.now(timezone.utc),
        source="suricata",
        event_type="ids_alert",
        severity=8,
        label=label,
        attack_type="sql_injection",
        action=action,
        verdict="dropped" if action == "block" else "unknown",
        src_ip=src_ip,
        dst_ip="203.0.113.10",
        src_port=40000,
        dst_port=80,
        protocol="TCP",
        confidence=confidence,
        event_confidence=confidence,
        decision_route="llm_review",
        analysis_status="not_required",
        normalized_data={"engine": "suricata", "assessment": "signature_alert"},
    )


def _queue_one(db, event: SecurityEvent) -> AnalysisRequest:
    db.add(event)
    db.commit()
    assert queue_pending_analysis(db) == 1
    db.commit()
    row = db.scalar(
        select(AnalysisRequest).where(AnalysisRequest.event_id == event.event_id)
    )
    assert row is not None
    return row


def test_stub_malicious_closes_the_loop_to_an_approved_policy(db) -> None:
    _queue_one(db, _event())

    result = run_once(client=StubLLMClient())
    assert result["status"] == "ok"
    assert result["provider"] == "stub"
    assert result["processed"] == 1
    assert result["approved"] == 1

    db.expire_all()
    request = db.scalar(
        select(AnalysisRequest).where(AnalysisRequest.event_id == "evt:close:1")
    )
    assert request.status == "completed"
    assert request.llm_verdict == "malicious"
    assert request.llm_confidence == 0.95
    assert request.model == STUB_MODEL

    event = db.scalar(
        select(SecurityEvent).where(SecurityEvent.event_id == "evt:close:1")
    )
    # The verdict must not leak into the event confidence.
    assert event.event_confidence == 0.60
    assert event.confidence == 0.60

    approved = approved_policies(db)
    assert len(approved) == 1
    assert approved[0].source == "llm"
    assert approved[0].selector["src_ip"] == "10.0.0.2"

    # And the executor can actually apply it.
    mark_applied(db, approved[0], executor="test", target="dataset:test:10.0.0.2")
    assert approved[0].state == "active"


def test_stub_benign_produces_no_policy(db) -> None:
    _queue_one(db, _event("evt:close:2", label="normal", action="allow"))

    result = run_once(client=StubLLMClient())
    assert result["status"] == "ok"
    assert result["processed"] == 1
    assert result["approved"] == 0

    db.expire_all()
    assert db.scalars(select(Policy)).all() == []


def test_stub_low_confidence_policy_stays_validated(db) -> None:
    scheduled = _queue_one(db, _event("evt:close:3"))
    scheduled.request_payload = {
        **scheduled.request_payload,
        "stub_verdict": {
            "verdict": "malicious",
            "confidence": 0.60,
            "rationale": "scripted low-confidence malicious",
            "recommended_action": "block",
        },
    }
    db.commit()

    result = run_once(client=StubLLMClient())
    assert result["processed"] == 1
    assert result["approved"] == 0

    db.expire_all()
    assert approved_policies(db) == []
    # A validated policy is not `pending` and not executable either.
    assert pending_policies(db) == []
    policy = db.scalars(select(Policy)).one()
    assert policy.state == "validated"


def test_worker_without_provider_leaves_the_queue_untouched(db, monkeypatch) -> None:
    _queue_one(db, _event("evt:close:4"))

    from backend.core.config import Settings

    settings = Settings(
        database_url="postgresql+psycopg://unused/unused",
        llm_enabled=False,
        llm_provider="disabled",
    )
    monkeypatch.setattr("backend.llm.worker.get_settings", lambda: settings)

    result = run_once()
    assert result["status"] == "disabled"
    assert result["processed"] == 0

    db.expire_all()
    request = db.scalar(
        select(AnalysisRequest).where(AnalysisRequest.event_id == "evt:close:4")
    )
    assert request.status == "queued"
    assert db.scalars(select(Policy)).all() == []
