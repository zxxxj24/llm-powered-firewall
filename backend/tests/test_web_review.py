import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
from uuid import uuid4

import httpx
from sqlalchemy import select, update

from backend.core.config import Settings
from backend.db.session import SessionLocal
from backend.llm.web_worker import FixedThreshold, SummaryModel, read_usage, run, run_once
from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.models.service_control import DirectoryPublication, ServiceControl
from backend.policy.service_controls import record_directory_publication, record_handled_request
from backend.policy.web_review import claim_one, finish, prepare
from backend.schemas.service_controls import HandledObservation, PublishedDirectory
from backend.schemas.web_review import (
    LegacyWebSummary, PermissionFinding, PermissionSummary, PermissionSummaryV2, WebBehaviorSummary,
    WebRecommendation,
)

SERVICE = "web-test"


def observe(db, session_id, status=404, path=0, when=None, service=SERVICE, missing_state=None):
    return record_handled_request(
        db, service, HandledObservation(
            observation_id=uuid4(), request_id=uuid4(), session_id=session_id,
            handled_at=when or datetime.now(timezone.utc), status_code=status,
            path_key=f"{path:064x}",
            missing_resource_state=missing_state,
        ),
        600, review_mode="enforce",
    )


RECOMMENDATION = WebRecommendation(
    action="rate_limit", reason="Repeated missing resources.",
    feature_refs=["not_found_count", "distinct_not_found_paths"],
)


def test_threshold_uses_the_same_summary_and_provider_usage_is_typed():
    summary = LegacyWebSummary(
        observed_count=5, not_found_count=4, distinct_not_found_paths=4, success_count=1, truncated=False,
    )
    assert asyncio.run(FixedThreshold().analyze(summary)).recommendation.action == "rate_limit"
    summary = summary.model_copy(update={"observed_count": 6, "success_count": 2})
    assert asyncio.run(FixedThreshold().analyze(summary)).recommendation.action == "monitor"
    usage = read_usage({"usage": {"prompt_tokens": 120, "completion_tokens": 30, "prompt_cache_hit_tokens": 40}})
    assert usage.cached_input_tokens == 40
    assert read_usage({"usage": {"prompt_tokens": 20, "completion_tokens": 30, "prompt_cache_hit_tokens": 40}}) is None


def test_retired_burst_is_suspicious_but_slow_retired_bookmarks_are_explained():
    summary = WebBehaviorSummary(
        observed_count=4, not_found_count=4, distinct_not_found_paths=4, success_count=0,
        truncated=False, waf_coverage="complete", waf_no_match_count=4, waf_matched_count=0,
        waf_unknown_count=0, waf_rule_ids=[], served_link_404_count=0, unknown_link_404_count=4,
        retired_404_count=4, unlisted_404_count=0, distinct_unlisted_paths=0, unlisted_span_ms=0,
        distinct_retired_paths=4, retired_span_ms=100,
    )
    assert summary.retired_burst()
    finding = asyncio.run(FixedThreshold().analyze(summary)).recommendation
    assert finding.assessment == "suspicious"
    assert finding.feature_refs == ["distinct_retired_paths", "retired_span_ms"]
    slow = summary.model_copy(update={"retired_span_ms": 2_500})
    assert not slow.retired_burst()
    assert asyncio.run(FixedThreshold().analyze(slow)).recommendation.assessment == "explained"


def test_persistent_unlisted_target_uses_the_measured_boundary():
    summary = WebBehaviorSummary(
        observed_count=4, not_found_count=4, distinct_not_found_paths=1, success_count=0,
        truncated=False, waf_coverage="complete", waf_no_match_count=4, waf_matched_count=0,
        waf_unknown_count=0, waf_rule_ids=[], served_link_404_count=0, unknown_link_404_count=4,
        retired_404_count=0, unlisted_404_count=4, distinct_unlisted_paths=1,
        unlisted_span_ms=9_692,
    )
    assert summary.persistent_target() and summary.eligible()
    finding = asyncio.run(FixedThreshold().analyze(summary)).recommendation
    assert finding.assessment == "suspicious"
    assert not summary.model_copy(update={"unlisted_span_ms": 8_999}).eligible()


def test_fixed_summary_is_bounded_to_service_session_and_anchor(db):
    session_id = uuid4()
    observe(db, uuid4())
    observe(db, session_id, service="other-service")
    now = datetime.now(timezone.utc)
    for index in (3, 0, 2, 1):
        observe(db, session_id, path=index, when=now - timedelta(milliseconds=100 - index))
    observe(db, session_id, status=200)
    lease = claim_one(db, SERVICE)
    summary = prepare(db, lease, SERVICE)
    assert summary.not_found_count == 4
    assert summary.distinct_not_found_paths == 4
    assert summary.observed_count == 4
    assert set(summary.model_dump()) == {
        "schema_version", "signal", "window_seconds", "observed_count", "not_found_count",
        "distinct_not_found_paths", "success_count", "truncated", "waf_coverage",
        "waf_no_match_count", "waf_matched_count", "waf_unknown_count", "waf_rule_ids",
        "served_link_404_count", "unknown_link_404_count",
    }
    assert summary.waf_coverage == "unknown"
    assert summary.waf_unknown_count == 4
    assert summary.waf_no_match_count == summary.waf_matched_count == 0
    assert finish(db, lease, SERVICE, "enforce", 600, recommendation=RECOMMENDATION)
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.summary_hash == summary.digest()
    assert summary.served_link_404_count == 0 and summary.unknown_link_404_count == 4
    assert job.decision_action == "monitor"
    assert job.failure_reason == "missing_independent_evidence"
    assert db.scalars(select(ServiceControl)).all() == []


def test_async_approval_keeps_an_existing_deterministic_control(db):
    session_id = uuid4()
    for index in range(6):
        existing = observe(db, session_id, status=200,
                           when=datetime.now(timezone.utc) - timedelta(seconds=6 if index < 5 else 0))
    for index in range(4):
        observe(db, session_id, path=index)
    lease = claim_one(db, SERVICE)
    assert prepare(db, lease, SERVICE).eligible()
    assert finish(db, lease, SERVICE, "enforce", 600, recommendation=RECOMMENDATION)
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.failure_reason == "missing_independent_evidence"
    assert job.decision_action == "monitor"
    assert [item.control_id for item in db.scalars(select(ServiceControl))] == [existing.control_id]


def test_concurrent_workers_and_reclaimed_lease_reject_old_writeback(db):
    session_id = uuid4()
    for index in range(4):
        observe(db, session_id, path=index)
    barrier = Barrier(2, timeout=5)

    def take():
        with SessionLocal() as connection:
            barrier.wait()
            return claim_one(connection, SERVICE)

    with ThreadPoolExecutor(max_workers=2) as workers:
        futures = [workers.submit(take) for _ in range(2)]
        claims = [claim for task in futures if (claim := task.result(timeout=10)) is not None]
    assert len(claims) == 1
    first = claims[0]
    summary = prepare(db, first, SERVICE)
    with db.begin():
        db.execute(update(AnalysisRequest).where(AnalysisRequest.analysis_id == first.analysis_id)
                   .values(lease_until=datetime.now(timezone.utc) - timedelta(seconds=1)))
    assert not finish(db, first, SERVICE, "enforce", 600, recommendation=RECOMMENDATION)
    renewed = claim_one(db, SERVICE)
    assert renewed.token != first.token
    assert prepare(db, renewed, SERVICE).digest() == summary.digest()
    assert not finish(db, first, SERVICE, "enforce", 600, recommendation=RECOMMENDATION)
    assert finish(db, renewed, SERVICE, "shadow", 600, recommendation=RECOMMENDATION)
    assert db.get(AnalysisRequest, first.analysis_id).failure_reason == "missing_independent_evidence"
    assert db.scalars(select(ServiceControl)).all() == []


def report_directory(db, session_id, when, paths=(0, 1, 2, 3), service=SERVICE, version="directory-v1"):
    publication = PublishedDirectory(
        request_id=uuid4(), session_id=session_id, directory_version=version, served_at=when,
        path_keys=[f"{path:064x}" for path in paths],
    )
    record_directory_publication(db, service, publication)
    return publication


def test_directory_alert_uses_same_service_session_and_prior_publication(db):
    session_id = uuid4()
    now = datetime.now(timezone.utc)
    prior = now - timedelta(seconds=1)
    publication = report_directory(db, session_id, prior)
    record_directory_publication(db, SERVICE, publication)
    for path in range(4):
        observe(db, session_id, path=path, when=now - timedelta(milliseconds=100 - path))
    lease = claim_one(db, SERVICE)
    assert prepare(db, lease, SERVICE) is None
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.status == "skipped" and job.decision_action == "monitor"
    assert job.failure_reason == "stale_directory_links"
    assert job.request_payload["served_link_404_count"] == 4
    assert job.request_payload["unknown_link_404_count"] == 0
    assert publication.directory_version not in str(job.request_payload)
    alert = db.scalar(select(SecurityEvent).where(SecurityEvent.event_type == "stale_directory_links"))
    assert alert.normalized_data["directory_version"] == publication.directory_version
    assert alert.normalized_data["review_event_id"] == job.event_id
    assert len(db.scalars(select(DirectoryPublication)).all()) == 1


def test_unrelated_publications_are_unknown_and_snapshot_stays_frozen(db):
    session_id = uuid4()
    now = datetime.now(timezone.utc)
    prior = now - timedelta(seconds=1)
    report_directory(db, uuid4(), prior)
    report_directory(db, session_id, prior, service="other-service")
    report_directory(db, session_id, now)  # Served after all of the 404s.
    for path in range(4):
        observe(db, session_id, path=path, when=now - timedelta(milliseconds=100 - path))
    lease = claim_one(db, SERVICE)
    summary = prepare(db, lease, SERVICE)
    assert (summary.served_link_404_count, summary.unknown_link_404_count) == (0, 4)
    report_directory(db, session_id, prior)  # Ingested after the snapshot was frozen.
    assert prepare(db, lease, SERVICE).digest() == summary.digest()
    assert db.scalar(select(SecurityEvent).where(SecurityEvent.event_type == "stale_directory_links")) is None


def observe_permission(db, session, path, decision, when, service=SERVICE):
    observation = HandledObservation(
        observation_id=uuid4(), request_id=uuid4(), session_id=session, handled_at=when,
        path_key=f"{path:064x}", status_code=200 if decision == "allowed" else 403,
        permission_decision=decision,
    )
    record_handled_request(db, service, observation, 600, review_mode="enforce")
    return observation


def test_permission_review_uses_separate_session_evidence_and_never_escalates(db):
    session_id, other = uuid4(), uuid4()
    now = datetime.now(timezone.utc) - timedelta(seconds=1)
    observe_permission(db, other, 0, "denied", now)
    observe_permission(db, session_id, 0, "denied", now, service="another-service")
    for path in range(4):
        observe(db, session_id, path=path, when=now + timedelta(milliseconds=path))
    observe_permission(db, session_id, 0, "allowed", now)
    observe_permission(db, session_id, 1, "denied", now + timedelta(milliseconds=1))
    observe_permission(db, session_id, 1, "denied", now + timedelta(milliseconds=2))
    anchor = observe_permission(db, session_id, 2, "revoked_grant", now + timedelta(milliseconds=3))
    first = claim_one(db, SERVICE)
    assert prepare(db, first, SERVICE).signal == "repeated_not_found"
    finish(db, first, SERVICE, "enforce", 600, recommendation=RECOMMENDATION)
    lease = claim_one(db, SERVICE)
    summary = prepare(db, lease, SERVICE)
    assert isinstance(summary, PermissionSummary)
    assert summary.permission_denial_count == 3 and summary.permission_allowed_count == 1
    assert summary.distinct_denied_resources == 2 and summary.distinct_unexplained_resources == 1
    assert summary.revoked_grant_denial_count == 1 and summary.expired_share_denial_count == 0
    assert all(secret not in summary.model_dump_json() for secret in (
        str(session_id), str(anchor.request_id), anchor.path_key,
    ))
    assert finish(db, lease, SERVICE, "enforce", 600, recommendation=RECOMMENDATION)
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.status == "failed" and job.failure_reason == "invalid_model_output"
    assert job.response is None and job.decision_action == "monitor"
    assert db.scalars(select(ServiceControl)).all() == []


def test_permission_fixed_findings_follow_typed_application_evidence():
    summary = PermissionSummary(
        permission_denial_count=3, permission_allowed_count=0, distinct_denied_resources=3,
        distinct_unexplained_resources=3, expired_share_denial_count=0, revoked_grant_denial_count=0,
        truncated=False,
    )
    result = asyncio.run(FixedThreshold().analyze(summary)).recommendation
    assert isinstance(result, PermissionFinding) and result.assessment == "suspicious"
    for expected, changes in (
        ("explained", {"distinct_unexplained_resources": 0, "expired_share_denial_count": 3}),
        ("inconclusive", {"distinct_unexplained_resources": 1, "distinct_denied_resources": 1}),
    ):
        finding = asyncio.run(FixedThreshold().analyze(summary.model_copy(update=changes))).recommendation
        assert finding.assessment == expected and finding.action == "monitor"


def test_permission_worker_sends_only_unresolved_summary_to_deepseek(db, monkeypatch):
    recent = datetime.now(timezone.utc) - timedelta(seconds=2)
    for decision in ("expired_share", "denied"):
        session = uuid4()
        for index in range(3):
            observe_permission(db, session, 0, decision, recent + timedelta(milliseconds=index))
    mixed = uuid4()
    for index, decision in enumerate(("revoked_grant", "denied", "denied")):
        observe_permission(db, mixed, index, decision, recent + timedelta(milliseconds=index))
    with db.begin():
        db.execute(update(AnalysisRequest).values(created_at=recent))

    calls = []
    def respond(request):
        body = json.loads(request.content)
        assert body["model"] == "deepseek-flash"
        assert body["thinking"] == {"type": "disabled"} and "tools" not in body
        summary = PermissionSummaryV2.model_validate_json(body["messages"][1]["content"])
        assert summary.distinct_unexplained_resources == 2 and summary.revoked_grant_denial_count == 1
        calls.append(summary.digest())
        finding = PermissionFinding(
            action="monitor", assessment="suspicious", reason="Two unexplained resources.",
            feature_refs=["distinct_unexplained_resources"],
        )
        return httpx.Response(200, json={"model": "deepseek-flash", "choices": [
            {"message": {"content": finding.model_dump_json()}},
        ]})

    client = httpx.AsyncClient
    monkeypatch.setattr("backend.llm.web_worker.httpx.AsyncClient",
                        lambda **kwargs: client(transport=httpx.MockTransport(respond), **kwargs))
    settings = Settings(
        firewall_mode="soft_actions", service_control_service_id=SERVICE, service_control_token_file="fixture-token",
        web_review_mode="shadow", web_review_provider="deepseek", web_review_model="deepseek-flash",
    )
    model = SummaryModel(settings, "fixture-key")
    assert asyncio.run(run_once(settings, model))
    assert asyncio.run(run_once(settings, model))
    assert asyncio.run(run_once(settings, model))
    jobs = list(db.scalars(select(AnalysisRequest)))
    fixed = {job.response["assessment"] for job in jobs if job.inference["provider"] == "threshold"}
    assert fixed == {"explained", "inconclusive"}
    model_job, = [job for job in jobs if job.inference["provider"] == "deepseek"]
    assert model_job.response["assessment"] == "suspicious"
    assert calls == [model_job.summary_hash]
    assert all(job.decision_action == "monitor" for job in jobs)
    assert db.scalars(select(ServiceControl)).all() == []


def test_summary_model_warms_up_with_a_minimal_request(monkeypatch):
    calls = []

    def respond(request):
        calls.append(json.loads(request.content))
        return httpx.Response(200, json={"model": "qwen-test"})

    client = httpx.AsyncClient
    monkeypatch.setattr("backend.llm.web_worker.httpx.AsyncClient",
                        lambda **kwargs: client(transport=httpx.MockTransport(respond), **kwargs))
    settings = Settings(
        firewall_mode="soft_actions", service_control_service_id=SERVICE,
        service_control_token_file="fixture-token", web_review_mode="shadow",
        web_review_provider="openai", web_review_model="qwen-test",
        web_review_base_url="http://model.example/v1", web_review_warmup_keep_alive="60m",
    )
    model = SummaryModel(settings, "fixture-key")
    assert asyncio.run(model.warmup()) is True
    assert asyncio.run(model.warmup()) is True
    assert len(calls) == 1
    assert calls[0]["model"] == "qwen-test" and calls[0]["max_tokens"] == 1
    assert calls[0]["keep_alive"] == "60m"
    assert calls[0]["messages"] == [{"role": "user", "content": "Reply with OK."}]


def test_worker_warms_the_model_before_claiming_a_job(monkeypatch, tmp_path):
    events = []
    ready_file = tmp_path / "web-review-ready"

    class WarmModel:
        async def analyze(self, _summary):
            raise AssertionError("No review should be analyzed in this test")

        async def warmup(self):
            events.append("warmup")
            return True

    def fake_scan(_db, _service):
        events.append("scan")

    async def fake_run_once(_settings, _model):
        assert ready_file.exists(), "The worker must be ready before claiming work"
        events.append("claim")
        return False

    monkeypatch.setattr("backend.llm.web_worker.scan_protected_routes", fake_scan)
    monkeypatch.setattr("backend.llm.web_worker.run_once", fake_run_once)
    settings = Settings(
        firewall_mode="soft_actions", service_control_service_id=SERVICE,
        service_control_token_file="fixture-token", web_review_mode="shadow",
        web_review_provider="stub", web_review_ready_file=str(ready_file),
    )
    asyncio.run(run(settings, WarmModel(), once=True))
    assert events == ["scan", "warmup", "claim"]
    assert ready_file.read_text(encoding="utf-8") == "ready\n"


def test_worker_does_not_claim_while_warmup_is_failing(monkeypatch, tmp_path):
    events = []
    ready_file = tmp_path / "web-review-ready"

    class FailingModel:
        async def analyze(self, _summary):
            raise AssertionError("The worker must not analyze while the model is cold")

        async def warmup(self):
            events.append("warmup")
            raise httpx.ConnectError("model unavailable")

    def fake_scan(_db, _service):
        events.append("scan")

    async def fake_run_once(_settings, _model):
        raise AssertionError("The worker must not claim work while warm-up is failing")

    monkeypatch.setattr("backend.llm.web_worker.scan_protected_routes", fake_scan)
    monkeypatch.setattr("backend.llm.web_worker.run_once", fake_run_once)
    settings = Settings(
        firewall_mode="soft_actions", service_control_service_id=SERVICE,
        service_control_token_file="fixture-token", web_review_mode="shadow",
        web_review_provider="openai", web_review_model="qwen-test",
        web_review_base_url="http://model.example/v1",
        web_review_ready_file=str(ready_file),
    )
    asyncio.run(run(settings, FailingModel(), once=True))
    assert events == ["scan", "warmup"]
    assert not ready_file.exists()


def test_single_unlisted_target_can_be_reviewed_again_after_persisting(db, monkeypatch):
    now, session = datetime.now(timezone.utc), uuid4()

    class EarlierClock:
        @staticmethod
        def now(_timezone):
            return now - timedelta(seconds=3)

    with monkeypatch.context() as patch:
        patch.setattr("backend.policy.service_controls.datetime", EarlierClock)
        for index in range(4):
            observe(db, session, when=now - timedelta(seconds=11) + timedelta(milliseconds=index),
                    missing_state="unlisted")
    initial = claim_one(db, SERVICE)
    assert initial is not None
    assert prepare(db, initial, SERVICE) is None
    observe(db, session, when=now, missing_state="unlisted")
    persistent = claim_one(db, SERVICE)
    assert persistent is not None
    summary = prepare(db, persistent, SERVICE)
    assert summary.schema_version == "context-v4" and summary.persistent_target()
    finding = asyncio.run(FixedThreshold().analyze(summary)).recommendation
    assert finish(db, persistent, SERVICE, "enforce", 600, recommendation=finding)
    job = db.get(AnalysisRequest, persistent.analysis_id)
    assert job.response["assessment"] == "suspicious" and job.decision_action == "monitor"
    assert db.scalars(select(ServiceControl)).all() == []


def test_permission_policy_downgrades_a_single_resource_suspicion(db):
    session = uuid4()
    now = datetime.now(timezone.utc)
    for _ in range(3):
        observe_permission(db, session, 0, "denied", now)
    lease = claim_one(db, SERVICE)
    assert prepare(db, lease, SERVICE).distinct_unexplained_resources == 1
    finding = PermissionFinding(action="monitor", assessment="suspicious", reason="Repeated access",
                                feature_refs=["permission_denial_count"])
    assert finish(db, lease, SERVICE, "shadow", 600, recommendation=finding)
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.response["assessment"] == "inconclusive"
    assert job.failure_reason == "missing_independent_evidence"


def mixed_permission_session(db, when):
    session = uuid4()
    for index, decision in enumerate(("revoked_grant", "denied", "denied")):
        observe_permission(db, session, index, decision, when + timedelta(milliseconds=index))
    return session


def test_permission_rate_limit_requires_enforce_and_two_unexplained_resources(db):
    session = mixed_permission_session(db, datetime.now(timezone.utc) - timedelta(seconds=1))
    lease = claim_one(db, SERVICE)
    assert prepare(db, lease, SERVICE).distinct_unexplained_resources == 2
    finding = PermissionFinding(
        action="rate_limit", assessment="suspicious", reason="Two unexplained resources.",
        feature_refs=["distinct_unexplained_resources"],
    )
    assert finish(db, lease, SERVICE, "enforce", 600, recommendation=finding)
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.status == "completed" and job.decision_action == "rate_limit"
    assert job.response["action"] == "rate_limit" and job.failure_reason is None
    control, = db.scalars(select(ServiceControl)).all()
    assert control.state == "approved" and control.session_id == session
    assert control.review_id == lease.analysis_id and control.evidence_count == 2
    assert control.approval_evidence["method"] == "verified_permission_review"
    assert len(control.approval_evidence["evidence_request_ids"]) == 2


def test_permission_rate_limit_is_not_applied_in_shadow_mode(db):
    session = mixed_permission_session(db, datetime.now(timezone.utc) - timedelta(seconds=1))
    lease = claim_one(db, SERVICE)
    prepare(db, lease, SERVICE)
    finding = PermissionFinding(
        action="rate_limit", assessment="suspicious", reason="Two unexplained resources.",
        feature_refs=["distinct_unexplained_resources"],
    )
    assert finish(db, lease, SERVICE, "shadow", 600, recommendation=finding)
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.status == "completed" and job.decision_action == "monitor"
    assert job.response["action"] == "rate_limit" and job.failure_reason == "shadow_mode"
    assert db.scalars(select(ServiceControl)).all() == []


def test_permission_rate_limit_requires_the_evidence_reference(db):
    session = mixed_permission_session(db, datetime.now(timezone.utc) - timedelta(seconds=1))
    lease = claim_one(db, SERVICE)
    prepare(db, lease, SERVICE)
    finding = PermissionFinding(
        action="rate_limit", assessment="suspicious", reason="Two unexplained resources.",
        feature_refs=["permission_denial_count"],
    )
    assert finish(db, lease, SERVICE, "enforce", 600, recommendation=finding)
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.status == "completed" and job.decision_action == "monitor"
    assert job.failure_reason == "missing_independent_evidence"
    assert db.scalars(select(ServiceControl)).all() == []


def test_permission_legacy_summary_cannot_create_a_control(db):
    session = mixed_permission_session(db, datetime.now(timezone.utc) - timedelta(seconds=1))
    lease = claim_one(db, SERVICE)
    summary = prepare(db, lease, SERVICE)
    legacy = PermissionSummary(**summary.model_dump(exclude={"schema_version"}))
    with db.begin():
        job = db.get(AnalysisRequest, lease.analysis_id)
        job.request_payload = legacy.model_dump()
        job.summary_hash = legacy.digest()
    finding = PermissionFinding(
        action="rate_limit", assessment="suspicious", reason="Two unexplained resources.",
        feature_refs=["distinct_unexplained_resources"],
    )
    assert finish(db, lease, SERVICE, "enforce", 600, recommendation=finding)
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.decision_action == "monitor" and job.failure_reason == "missing_independent_evidence"
    assert db.scalars(select(ServiceControl)).all() == []


def test_404_with_no_positive_behavior_signal_finishes_without_model(db):
    now, session = datetime.now(timezone.utc), uuid4()
    for index in range(4):
        observe(db, session, path=index, when=now - timedelta(seconds=4 - index), missing_state="unlisted")
    with db.begin():
        db.execute(update(AnalysisRequest).values(created_at=now - timedelta(seconds=2)))

    class UnexpectedModel:
        async def analyze(self, _summary):
            raise AssertionError("The fixed evidence gate already determined the outcome")

    settings = Settings(firewall_mode="soft_actions", service_control_service_id=SERVICE,
                        service_control_token_file="fixture-token", web_review_mode="shadow",
                        web_review_provider="openai")
    assert asyncio.run(run_once(settings, UnexpectedModel()))
    job = db.scalars(select(AnalysisRequest)).one()
    assert job.inference["provider"] == "threshold"
    assert job.response["assessment"] == "inconclusive"
