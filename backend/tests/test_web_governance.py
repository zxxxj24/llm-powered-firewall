import asyncio
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select, update
from pydantic import ValidationError

from backend.llm.web_worker import run_once
from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.models.service_control import ServiceControl, ServiceObservation
from backend.models.web_governance import WebException, WebReviewFeedback
from backend.core.config import Settings
from backend.policy.service_controls import (
    record_handled_request,
    route_success_baseline,
)
from backend.policy.web_review import claim_one, prepare
from backend.schemas.service_controls import HandledObservation

SERVICE = "governance-web"


def observe(db, session_id, *, path=0, when=None, service=SERVICE, route_group="resources", **updates):
    return record_handled_request(
        db, service,
        HandledObservation(
            observation_id=uuid4(), request_id=uuid4(), session_id=session_id,
            handled_at=when or datetime.now(timezone.utc), status_code=404,
            path_key=f"{path:064x}", missing_resource_state="unlisted",
            route_group=route_group, **updates,
        ),
        600, review_mode="enforce",
    )


def success(db, session_id, *, when=None, service=SERVICE, route="probe", **updates):
    return record_handled_request(
        db, service,
        HandledObservation(
            observation_id=uuid4(), request_id=uuid4(), session_id=session_id,
            handled_at=when or datetime.now(timezone.utc), status_code=200,
            route_group=route, **updates,
        ),
        600, review_mode="off",
    )


def four_external_404(db, session_id):
    now = datetime.now(timezone.utc)
    for path in range(4):
        observe(db, session_id, path=path, when=now - timedelta(milliseconds=20 - path),
                referrer_kind="external")


def test_observation_context_fields_are_validated_and_stored(db):
    with pytest.raises(ValidationError):
        HandledObservation(
            observation_id=uuid4(), request_id=uuid4(), session_id=uuid4(),
            handled_at=datetime.now(timezone.utc), automation_kind="unknown",
        )
    with pytest.raises(ValidationError):
        HandledObservation(
            observation_id=uuid4(), request_id=uuid4(), session_id=uuid4(),
            handled_at=datetime.now(timezone.utc), resource_units=-1,
        )
    session_id = uuid4()
    record_handled_request(
        db, SERVICE, HandledObservation(
            observation_id=uuid4(), request_id=uuid4(), session_id=session_id,
            handled_at=datetime.now(timezone.utc), status_code=200, route_group="probe",
            automation_kind="health_check", referrer_kind="none", resource_units=12,
        ), 600, review_mode="off",
    )
    row = db.scalar(select(ServiceObservation))
    assert (row.automation_kind, row.referrer_kind, row.resource_units) == ("health_check", "none", 12)


def test_external_referrer_lowers_risk_and_can_suppress_a_low_risk_review(db):
    four_external_404(db, uuid4())
    lease = claim_one(db, SERVICE)
    assert lease is not None
    assert prepare(db, lease, SERVICE, 50) is None
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.status == "skipped" and job.failure_reason == "below_risk_threshold"
    assert job.risk_score == 45 and job.risk_band == "low"
    assert job.risk_factors["adjustments"] == [{
        "factor": "external_referrer", "delta": -10, "detail": "本次未登记 404 全部带外部来源",
    }]
    event = db.scalar(select(SecurityEvent))
    assert event.action == "observe" and event.decision_route == "record"
    assert event.normalized_data["suppressed_by_risk"] is True


def test_known_automation_lowers_the_review_risk(db):
    session_id = uuid4()
    now = datetime.now(timezone.utc)
    for path in range(4):
        observe(db, session_id, path=path, when=now - timedelta(milliseconds=20 - path),
                automation_kind="health_check", referrer_kind="none")
    lease = claim_one(db, SERVICE)
    assert prepare(db, lease, SERVICE, 50) is None
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.risk_score == 15 and job.risk_band == "low"
    assert job.risk_factors["adjustments"][0]["factor"] == "known_automation"


def test_worker_applies_the_configured_risk_threshold(db):
    four_external_404(db, uuid4())
    with db.begin():
        db.execute(update(AnalysisRequest).values(
            created_at=datetime.now(timezone.utc) - timedelta(seconds=2),
        ))
    settings = Settings(
        firewall_mode="soft_actions", service_control_service_id=SERVICE,
        service_control_token_file="fixture-token", web_review_mode="shadow",
        web_review_provider="stub", web_review_min_risk=50,
    )

    class UnexpectedModel:
        async def analyze(self, _summary):
            raise AssertionError("A below-threshold review must not reach the model")

    assert asyncio.run(run_once(settings, UnexpectedModel()))
    job = db.scalar(select(AnalysisRequest))
    assert job.status == "skipped" and job.failure_reason == "below_risk_threshold"
    assert job.risk_score == 45


def test_unknown_404s_without_context_keep_the_default_review_risk(db):
    session_id = uuid4()
    now = datetime.now(timezone.utc)
    for path in range(4):
        observe(db, session_id, path=path, when=now - timedelta(milliseconds=20 - path))
    lease = claim_one(db, SERVICE)
    summary = prepare(db, lease, SERVICE, 50)
    assert summary is not None
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.risk_score == 55 and job.risk_band == "medium"


def test_known_automation_skips_the_frequency_control(db):
    session_id = uuid4()
    now = datetime.now(timezone.utc)
    for index in range(6):
        assert success(db, session_id, when=now - timedelta(seconds=6 if index == 0 else 0),
                       automation_kind="health_check") is None
    assert db.scalars(select(ServiceControl)).all() == []


def test_matching_route_baseline_suppresses_the_frequency_control(db):
    now = datetime.now(timezone.utc)
    for _ in range(3):
        peer = uuid4()
        db.add_all([
            ServiceObservation(
                observation_id=uuid4(), request_id=uuid4(), session_id=peer, service_id=SERVICE,
                handled_at=now - timedelta(seconds=60), status_code=200,
                route_group="probe", permission_decision=None, profile_only=False,
            ) for _ in range(12)
        ])
    db.commit()
    assert route_success_baseline(db, SERVICE, "probe", uuid4(), now) == (3, 12)
    db.rollback()

    session_id = uuid4()
    for index in range(6):
        assert success(db, session_id, when=now - timedelta(seconds=6 if index == 0 else 0)) is None
    assert db.scalars(select(ServiceControl)).all() == []


def test_known_automation_peers_do_not_suppress_the_frequency_control(db):
    now = datetime.now(timezone.utc)
    for _ in range(3):
        peer = uuid4()
        db.add_all([
            ServiceObservation(
                observation_id=uuid4(), request_id=uuid4(), session_id=peer, service_id=SERVICE,
                handled_at=now - timedelta(seconds=60), status_code=200,
                route_group="probe", permission_decision=None, profile_only=False,
                automation_kind="monitor",
            ) for _ in range(12)
        ])
    db.commit()
    assert route_success_baseline(db, SERVICE, "probe", uuid4(), now) == (0, 0)
    db.rollback()

    session_id = uuid4()
    control = None
    for index in range(6):
        control = success(
            db, session_id, when=now - timedelta(seconds=6 if index == 0 else 0),
        )
    assert control is not None and control.state == "approved"


def test_resource_budget_overrides_a_high_route_baseline(db):
    now = datetime.now(timezone.utc)
    for _ in range(3):
        peer = uuid4()
        db.add_all([
            ServiceObservation(
                observation_id=uuid4(), request_id=uuid4(), session_id=peer, service_id=SERVICE,
                handled_at=now - timedelta(seconds=60), status_code=200,
                route_group="probe", permission_decision=None, profile_only=False,
            ) for _ in range(12)
        ])
    db.commit()
    assert route_success_baseline(db, SERVICE, "probe", uuid4(), now) == (3, 12)
    db.rollback()

    session_id = uuid4()
    control = None
    for index in range(6):
        observation = HandledObservation(
            observation_id=uuid4(), request_id=uuid4(), session_id=session_id,
            handled_at=now - timedelta(seconds=6 if index == 0 else 0),
            status_code=200, route_group="probe", resource_units=20,
        )
        control = record_handled_request(
            db, SERVICE, observation, 600, review_mode="off", session_resource_budget=100,
        )
    assert control is not None and control.state == "approved"
    assert "session_resource_budget" in control.approval_evidence["checks"]


def test_false_positive_feedback_creates_a_scoped_ttl_exception(client, db):
    session_id = uuid4()
    four_external_404(db, session_id)
    job = db.scalar(select(AnalysisRequest))
    response = client.post(
        f"/api/v1/analysis/requests/{job.analysis_id}/feedback",
        json={"reason": "Known external broken links", "ttl_seconds": 600, "operator": "pytest"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["disposition"] == "false_positive"
    assert body["exception_id"] and body["exception_expires_at"]
    exception = db.get(WebException, UUID(body["exception_id"]))
    assert exception.route_group == "resources" and exception.referrer_kind == "external"
    assert exception.signal == "repeated_not_found" and exception.created_by == "pytest"
    assert db.scalar(select(func.count()).select_from(WebReviewFeedback)) == 1
    db.rollback()

    four_external_404(db, uuid4())
    assert db.scalar(select(func.count()).select_from(AnalysisRequest)) == 1
    suppressed = next((
        event for event in db.scalars(select(SecurityEvent).where(SecurityEvent.action == "observe"))
        if (event.normalized_data or {}).get("suppressed_by_exception")
    ), None)
    assert suppressed is not None
    assert suppressed.normalized_data["suppressed_by_exception"] == body["exception_id"]
    db.rollback()

    # A different referrer context is outside the exception scope.
    session_id = uuid4()
    now = datetime.now(timezone.utc)
    for path in range(4):
        observe(db, session_id, path=path, when=now - timedelta(milliseconds=20 - path))
    assert db.scalar(select(func.count()).select_from(AnalysisRequest)) == 2


def test_operator_can_list_and_revoke_an_exception(client, db, monkeypatch):
    four_external_404(db, uuid4())
    job = db.scalar(select(AnalysisRequest))
    created = client.post(
        f"/api/v1/analysis/requests/{job.analysis_id}/feedback",
        json={"reason": "Known monitoring", "operator": "pytest"},
    )
    assert created.status_code == 201, created.text
    exception_id = created.json()["exception_id"]
    settings = Settings(service_control_service_id=SERVICE, service_control_token_file="fixture-token")
    monkeypatch.setattr("backend.api.v1.endpoints.web_evidence.get_settings", lambda: settings)

    listed = client.get("/api/v1/web-evidence/exceptions")
    assert listed.status_code == 200
    assert any(row["exception_id"] == exception_id for row in listed.json())
    detail = client.get(f"/api/v1/analysis/requests/{job.analysis_id}")
    assert detail.status_code == 200 and detail.json()["feedback"]["exception_id"] == exception_id

    revoked = client.post(f"/api/v1/web-evidence/exceptions/{exception_id}/revoke")
    assert revoked.status_code == 200 and revoked.json()["revoked_at"]
    active = client.get("/api/v1/web-evidence/exceptions")
    assert all(row["exception_id"] != exception_id for row in active.json())


def test_expired_exception_does_not_suppress_a_new_signal(db):
    session_id = uuid4()
    four_external_404(db, session_id)
    job = db.scalar(select(AnalysisRequest))
    now = datetime.now(timezone.utc)
    exception = WebException(
        service_id=SERVICE, signal="repeated_not_found", route_group="resources",
        referrer_kind="external", reason="Expired fixture", created_by="pytest",
        source_analysis_id=job.analysis_id, created_at=now - timedelta(minutes=5),
        expires_at=now - timedelta(seconds=1),
    )
    db.add(exception)
    db.commit()
    four_external_404(db, uuid4())
    assert db.scalar(select(func.count()).select_from(AnalysisRequest)) == 2
