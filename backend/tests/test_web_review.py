import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
from uuid import uuid4

from sqlalchemy import select, update

from backend.db.session import SessionLocal
from backend.llm.web_worker import FixedThreshold, read_usage
from backend.models.analysis import AnalysisRequest
from backend.models.service_control import ServiceControl
from backend.policy.service_controls import record_handled_request
from backend.policy.web_review import claim_one, finish, prepare
from backend.schemas.service_controls import HandledObservation
from backend.schemas.web_review import WebRecommendation, WebSummary

SERVICE = "web-test"


def observe(db, session_id, status=404, path=0, when=None, service=SERVICE):
    return record_handled_request(
        db, service, HandledObservation(
            observation_id=uuid4(), request_id=uuid4(), session_id=session_id,
            handled_at=when or datetime.now(timezone.utc), status_code=status,
            path_key=f"{path:064x}",
        ),
        600, review_mode="enforce",
    )


RECOMMENDATION = WebRecommendation(
    action="rate_limit", reason="Repeated missing resources.",
    feature_refs=["not_found_count", "distinct_not_found_paths"],
)


def test_threshold_uses_the_same_summary_and_provider_usage_is_typed():
    summary = WebSummary(
        observed_count=5, not_found_count=4, distinct_not_found_paths=4, success_count=1, truncated=False,
    )
    assert asyncio.run(FixedThreshold().analyze(summary)).recommendation.action == "rate_limit"
    summary = summary.model_copy(update={"observed_count": 6, "success_count": 2})
    assert asyncio.run(FixedThreshold().analyze(summary)).recommendation.action == "monitor"
    usage = read_usage({"usage": {"prompt_tokens": 120, "completion_tokens": 30, "prompt_cache_hit_tokens": 40}})
    assert usage.cached_input_tokens == 40
    assert read_usage({"usage": {"prompt_tokens": 20, "completion_tokens": 30, "prompt_cache_hit_tokens": 40}}) is None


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
    }
    assert summary.waf_coverage == "unavailable"
    assert finish(db, lease, SERVICE, "enforce", 600, recommendation=RECOMMENDATION)
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.summary_hash == summary.digest()
    assert job.decision_action == "rate_limit"


def test_async_approval_keeps_an_existing_deterministic_control(db):
    session_id = uuid4()
    for _ in range(6):
        existing = observe(db, session_id, status=200)
    for index in range(4):
        observe(db, session_id, path=index)
    lease = claim_one(db, SERVICE)
    assert prepare(db, lease, SERVICE).eligible()
    assert finish(db, lease, SERVICE, "enforce", 600, recommendation=RECOMMENDATION)
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.failure_reason == "existing_control"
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
    assert db.get(AnalysisRequest, first.analysis_id).failure_reason == "shadow_mode"
    assert db.scalars(select(ServiceControl)).all() == []
