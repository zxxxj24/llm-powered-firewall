import asyncio
from datetime import timedelta
from uuid import uuid4

from sqlalchemy import func, select

from backend.llm.web_worker import FixedThreshold
from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.models.service_control import ServiceControl, ServiceObservation
from backend.models.web_waf import WebWafTransaction
from backend.policy.protected_services import read_service_profile, scan_protected_routes
from backend.policy.web_review import claim_one, finish, prepare
from backend.schemas.web_review import RouteDeviationSummary

SERVICE = "protected-web"


def observation(now, route, session, age, status=200, service=SERVICE):
    return ServiceObservation(
        observation_id=uuid4(), request_id=uuid4(), handled_at=now - timedelta(seconds=age),
        service_id=service, route_group=route, session_id=session, status_code=status, profile_only=True,
    )


def test_service_fault_links_previously_successful_sessions_and_reports_coverage(db):
    healthy = [uuid4() for _ in range(3)]
    with db.begin():
        now = db.scalar(select(func.clock_timestamp()))
        db.add_all(observation(now, "reports", session, 90) for session in healthy)
        failures = [observation(now, "reports", session, 2, 503) for session in healthy]
        db.add_all(failures)
        db.add(observation(now, "reports", None, 1, 502))
        db.add(observation(now, "reports", uuid4(), 1, 500, "other-service"))
        db.add(WebWafTransaction(
            service_id=SERVICE, request_id=failures[0].request_id, coraza_transaction_id="complete",
            observed_at=now, interrupted=False, complete=True, rule_ids=[],
        ))
    with db.begin():
        profile = read_service_profile(db, SERVICE)
        route = profile.routes[0]
        assert (route.requests, route.trusted_session_requests, route.waf_complete_requests) == (4, 3, 1)
        assert route.status_counts == {"502": 1, "503": 3}
        assert route.investigate_service_fault and route.affected_previously_healthy_sessions == 3
    scan_protected_routes(db, SERVICE)
    scan_protected_routes(db, SERVICE)
    event = db.scalar(select(SecurityEvent))
    assert event.event_type == "service_route_fault"
    assert event.normalized_data == {"scope": "service", "service_id": SERVICE,
                                     "route_group": "reports", "affected_sessions": 3}
    assert db.scalar(select(func.count()).select_from(SecurityEvent)) == 1
    assert db.scalar(select(func.count()).select_from(AnalysisRequest)) == 0


def test_only_sustained_same_route_deviation_enters_shadow_review(db):
    with db.begin():
        now = db.scalar(select(func.clock_timestamp()))
        peers = [uuid4() for _ in range(3)]
        db.add_all(observation(now, "catalog", session, 90) for session in peers)
        sustained, one_half, insufficient = uuid4(), uuid4(), uuid4()
        db.add_all(observation(now, "catalog", sustained, age) for age in (44, 43, 42, 41, 8, 7, 6, 5))
        db.add_all(observation(now, "catalog", one_half, 9) for _ in range(10))
        db.add_all(observation(now, "new-route", insufficient, age) for age in (44, 43, 42, 41, 8, 7, 6, 5))
        # Suspected faults take priority over a route-level burst, without affecting the catalog.
        db.add_all(observation(now, "reports", session, 90) for session in peers)
        db.add_all(observation(now, "reports", session, 4, 503) for session in peers)
        db.add_all(observation(now, "reports", sustained, age) for age in (44, 43, 42, 41, 8, 7, 6, 5))
    scan_protected_routes(db, SERVICE)
    scan_protected_routes(db, SERVICE)
    lease = claim_one(db, SERVICE)
    summary = prepare(db, lease, SERVICE)
    assert isinstance(summary, RouteDeviationSummary)
    assert (summary.first_half_requests, summary.second_half_requests, summary.baseline_p95_per_half) == (4, 4, 1)
    payload = summary.model_dump_json()
    assert str(sustained) not in payload and "catalog" not in payload
    result = asyncio.run(FixedThreshold().analyze(summary))
    assert result.recommendation.action == "rate_limit"
    assert finish(db, lease, SERVICE, "enforce", 30, recommendation=result.recommendation, model=result.model)
    job = db.get(AnalysisRequest, lease.analysis_id)
    assert job.decision_action == "monitor" and job.response["action"] == "rate_limit"
    assert db.scalar(select(func.count()).select_from(AnalysisRequest)) == 1
    assert db.scalars(select(ServiceControl)).all() == []
