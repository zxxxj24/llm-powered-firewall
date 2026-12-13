"""Step 1 contract tests: policy state machine and LLM verdict intake.

These tests pin the two invariants that Step 1 exists to enforce:

1. a ``pending`` policy can never reach an executor;
2. ``event_confidence`` and ``llm_confidence`` stay separate values.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.core.config import Settings
from backend.core.exceptions import AppError
from backend.llm import worker
from backend.main import create_app
from backend.models.analysis import AnalysisRequest
from backend.models.policy import Policy
from backend.models.security_event import SecurityEvent
from backend.policy.llm_intake import submit_llm_verdict
from backend.policy.service import (
    approved_policies,
    create_policy,
    mark_applied,
    pending_policies,
)
from backend.schemas.llm import LLMVerdictCreate
from backend.schemas.policy import PolicyCreate, PolicySelector

EVENT_ID = "evt:llm:1"


def _event(
    event_id: str = EVENT_ID,
    *,
    src_ip: str | None = "10.0.0.2",
    confidence: float | None = 0.6,
    route: str = "llm_review",
) -> SecurityEvent:
    return SecurityEvent(
        event_id=event_id,
        event_time=datetime(2026, 11, 17, 12, 0, tzinfo=timezone.utc),
        source="suricata",
        event_type="ids_alert",
        severity=8,
        label="attack",
        attack_type="sql_injection",
        action="alert",
        verdict="unknown",
        src_ip=src_ip,
        confidence=confidence,
        event_confidence=confidence,
        decision_route=route,
        analysis_status="queued",
        normalized_data={"engine": "suricata", "assessment": "signature_alert"},
    )


def _policy_payload(**overrides):
    value = {
        "name": "state machine probe",
        "action": "block",
        "ttl_seconds": 60,
        "reason": "state machine probe for step 1",
        "selector": {"src_ip": "10.0.0.7"},
    }
    value.update(overrides)
    return value


def _verdict(**overrides):
    value = {
        "event_id": EVENT_ID,
        "llm_verdict": "malicious",
        "llm_confidence": 0.95,
        "rationale": "SQLi payload with native drop evidence",
        "evidence_refs": [EVENT_ID],
        "recommended_action": "block",
        "model": "stub-llm",
        "prompt_version": "policy-v1",
    }
    value.update(overrides)
    return value


# --- state machine ---------------------------------------------------------


def test_pending_policy_is_invisible_and_not_executable(db) -> None:
    policy = create_policy(
        db,
        PolicyCreate(
            name="pending probe",
            action="block",
            ttl_seconds=60,
            reason="pending must never reach the data plane",
            selector=PolicySelector(src_ip="10.0.0.7"),
        ),
    )
    assert policy.state == "pending"
    assert [row.policy_id for row in pending_policies(db)] == [policy.policy_id]
    assert approved_policies(db) == []

    with pytest.raises(AppError) as excinfo:
        mark_applied(db, policy, executor="test", target="dataset:test:10.0.0.7")
    assert excinfo.value.code == "policy_not_approved"


def test_api_policy_is_validated_then_approved_before_apply(client, db) -> None:
    created = client.post("/api/v1/policies", json=_policy_payload())
    assert created.status_code == 201
    body = created.json()
    assert body["state"] == "approved"

    db.expire_all()
    policy = db.get(Policy, UUID(body["policy_id"]))
    assert policy is not None
    assert [row.policy_id for row in approved_policies(db)] == [policy.policy_id]

    mark_applied(db, policy, executor="test", target="dataset:test:10.0.0.7")
    assert policy.state == "active"


# --- LLM verdict intake ----------------------------------------------------


@pytest.mark.parametrize("llm_config", [{"llm_enabled": True}, {"llm_provider": "stub"}])
def test_shadow_rejects_enabled_legacy_llm(llm_config) -> None:
    with pytest.raises(ValueError, match="requires the legacy LLM worker to be disabled"):
        Settings(firewall_mode="shadow", **llm_config)


def test_shadow_disables_legacy_llm_writes_and_keeps_verdict_readable(
    client, db, monkeypatch
) -> None:
    db.add(_event())
    db.commit()
    path = "/api/v1/internal/llm/verdicts"
    recorded = client.post(path, json=_verdict(llm_verdict="benign"))
    assert recorded.status_code == 201
    analysis_id = recorded.json()["analysis_id"]

    settings = Settings(firewall_mode="shadow", llm_enabled=False, llm_provider="disabled")
    monkeypatch.setattr("backend.main.settings", settings)
    monkeypatch.setattr("backend.policy.llm_intake.get_settings", lambda: settings)
    monkeypatch.setattr("backend.llm.worker.get_settings", lambda: settings)

    with TestClient(create_app()) as shadow_client:
        assert shadow_client.post(path, json=_verdict()).status_code == 404
        history = shadow_client.get(f"/api/v1/analysis/requests/{analysis_id}")
    assert history.status_code == 200
    assert history.json()["llm_verdict"] == "benign"

    with pytest.raises(AppError) as denied:
        submit_llm_verdict(db, LLMVerdictCreate.model_validate(_verdict()))
    assert denied.value.code == "legacy_llm_verdict_disabled"

    class UnexpectedClient:
        def analyze(self, payload):
            pytest.fail("Legacy inference ran in shadow mode")

    def unexpected_session():
        pytest.fail("Legacy worker opened a database session in shadow mode")

    monkeypatch.setattr(worker, "SessionLocal", unexpected_session)
    assert worker.run_once(client=UnexpectedClient()) == {"status": "disabled", "processed": 0}
    assert db.get(AnalysisRequest, UUID(analysis_id)).llm_verdict == "benign"
    assert db.scalars(select(Policy)).all() == []


def test_malicious_verdict_with_high_confidence_is_approved(client, db) -> None:
    db.add(_event())
    db.commit()

    response = client.post("/api/v1/internal/llm/verdicts", json=_verdict())
    assert response.status_code == 201
    body = response.json()
    assert body["accepted"] is True
    assert body["policy_state"] == "approved"

    db.expire_all()
    policy = db.get(Policy, UUID(body["policy_id"]))
    assert policy is not None
    assert policy.source == "llm"
    assert policy.evidence_event_id == EVENT_ID


def test_malicious_verdict_below_threshold_stays_validated(client, db) -> None:
    db.add(_event())
    db.commit()

    response = client.post(
        "/api/v1/internal/llm/verdicts", json=_verdict(llm_confidence=0.60)
    )
    assert response.status_code == 201
    body = response.json()
    assert body["policy_state"] == "validated"

    db.expire_all()
    assert approved_policies(db) == []
    policy = db.get(Policy, UUID(body["policy_id"]))
    assert policy is not None and policy.state == "validated"


def test_benign_verdict_creates_no_policy(client, db) -> None:
    db.add(_event())
    db.commit()

    response = client.post(
        "/api/v1/internal/llm/verdicts",
        json=_verdict(llm_verdict="benign", llm_confidence=0.95, recommended_action="block"),
    )
    assert response.status_code == 201
    body = response.json()
    assert body["accepted"] is False
    assert body["policy_id"] is None

    db.expire_all()
    assert db.scalars(select(Policy)).all() == []


def test_verdict_for_unknown_event_is_rejected(client) -> None:
    response = client.post(
        "/api/v1/internal/llm/verdicts", json=_verdict(event_id="evt:missing")
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "event_not_found"


def test_verdict_with_unknown_evidence_ref_is_rejected(client, db) -> None:
    db.add(_event())
    db.commit()

    response = client.post(
        "/api/v1/internal/llm/verdicts",
        json=_verdict(evidence_refs=[EVENT_ID, "evt:not-in-db"]),
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "evidence_ref_not_found"


def test_verdict_cannot_block_a_whitelisted_address(client, db) -> None:
    db.add(_event(src_ip="10.0.0.1"))
    db.commit()

    response = client.post("/api/v1/internal/llm/verdicts", json=_verdict())
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "policy_whitelisted"

    db.expire_all()
    assert db.scalars(select(Policy)).all() == []


def test_recommended_action_is_not_trusted(client, db) -> None:
    """A model asking for an allow must not stop the policy centre's own checks."""
    db.add(_event(src_ip="10.0.0.1"))
    db.commit()

    response = client.post(
        "/api/v1/internal/llm/verdicts",
        json=_verdict(recommended_action="allow", llm_verdict="malicious"),
    )
    assert response.status_code == 409

    db.expire_all()
    assert db.scalars(select(Policy)).all() == []


def test_event_and_llm_confidence_are_kept_apart(client, db) -> None:
    db.add(_event(confidence=0.6))
    db.commit()

    response = client.post(
        "/api/v1/internal/llm/verdicts", json=_verdict(llm_confidence=0.95)
    )
    assert response.status_code == 201

    db.expire_all()
    event = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == EVENT_ID))
    assert event is not None
    assert event.event_confidence == 0.6
    assert event.confidence == 0.6

    request = db.scalar(
        select(AnalysisRequest).where(AnalysisRequest.event_id == EVENT_ID)
    )
    assert request is not None
    assert request.event_confidence == 0.6
    assert request.llm_confidence == 0.95
    assert request.llm_verdict == "malicious"
