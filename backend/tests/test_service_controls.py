from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.api.v1.endpoints import service_controls as routes
from backend.core.config import Settings
from backend.db.session import SessionLocal
from backend.main import create_app
from backend.models.policy import Policy
from backend.models.service_control import DirectoryPublication, ServiceControl
from backend.policy.service_controls import (
    acknowledge_loaded,
    record_handled_request,
    record_limited,
    record_restored,
    revoke,
    snapshot,
)
from backend.schemas.service_controls import ControlRecovery, HandledObservation, RateLimitHit


def handled(session_id, *, handled_at=None):
    return HandledObservation(
        observation_id=uuid4(),
        request_id=uuid4(),
        session_id=session_id,
        handled_at=handled_at or datetime.now(timezone.utc),
    )


def test_threshold_uses_distinct_recent_observations_from_one_service_and_session(db):
    a, b = uuid4(), uuid4()
    for _ in range(5):
        event = handled(a, handled_at=datetime.now(timezone.utc) - timedelta(seconds=6))
        assert record_handled_request(db, "one", event, 60) is None
        assert record_handled_request(db, "one", event, 60) is None
    stale = handled(a, handled_at=datetime.now(timezone.utc) - timedelta(seconds=11))
    assert record_handled_request(db, "one", stale, 60) is None
    assert record_handled_request(db, "two", handled(a), 60) is None
    assert record_handled_request(db, "one", handled(b), 60) is None
    assert snapshot(db, "one") == []

    trigger = handled(a)
    control = record_handled_request(db, "one", trigger, 60)
    assert control.state == "approved"
    assert control.evidence_observation_id == trigger.observation_id
    assert control.evidence_count == 6
    assert snapshot(db, "two") == []

    acknowledge_loaded(db, "two", control.control_id)
    assert control.state == "approved"
    acknowledge_loaded(db, "one", control.control_id)
    assert control.state == "active"
    original_expiry = control.expires_at
    assert record_handled_request(db, "one", handled(a), 60) is None
    assert control.expires_at == original_expiry

    before_revoke = handled(a)
    valid_hit = RateLimitHit(request_id=uuid4(), session_id=a, enforced_at=datetime.now(timezone.utc))
    assert revoke(db, "two", control.control_id) is None
    assert revoke(db, "one", control.control_id).state == "revoked"
    record_limited(db, "one", control.control_id, valid_hit)
    later = RateLimitHit(request_id=uuid4(), session_id=a, enforced_at=datetime.now(timezone.utc))
    record_limited(db, "one", control.control_id, later)
    assert control.first_limited_request_id == valid_hit.request_id
    verified = ControlRecovery(request_id=uuid4(), session_id=a, handled_at=datetime.now(timezone.utc))
    record_restored(db, "two", control.control_id, verified)
    assert control.restored_request_id is None
    record_restored(db, "one", control.control_id, verified)
    assert control.restored_request_id == verified.request_id
    acknowledge_loaded(db, "one", control.control_id)
    assert record_handled_request(db, "one", before_revoke, 60) is None
    assert record_handled_request(db, "one", handled(a), 60) is None
    assert snapshot(db, "one") == []
    assert db.scalars(select(Policy)).all() == []


def test_evaluation_groups_can_disable_the_legacy_six_request_control(db):
    session_id = uuid4()
    for index in range(6):
        assert record_handled_request(
            db, "evaluation", handled(session_id, handled_at=datetime.now(timezone.utc) - timedelta(seconds=6 - index)),
            60, deterministic_limits=False,
        ) is None
    assert snapshot(db, "evaluation") == []


def test_concurrent_threshold_crossings_authorize_only_one_control(db):
    session_id = uuid4()
    for _ in range(5):
        record_handled_request(db, "concurrent", handled(session_id, handled_at=datetime.now(timezone.utc)
                                                        - timedelta(seconds=6)), 60)
    barrier = Barrier(2, timeout=5)

    def submit():
        with SessionLocal() as connection:
            barrier.wait()
            return record_handled_request(connection, "concurrent", handled(session_id), 60)

    with ThreadPoolExecutor(max_workers=2) as workers:
        pending = [workers.submit(submit) for _ in range(2)]
        results = [item.result(timeout=10) for item in pending]
    assert sum(result is not None for result in results) == 1
    assert len(db.scalars(select(ServiceControl)).all()) == 1


def test_short_burst_and_cross_route_activity_do_not_open_a_control(db):
    session_id = uuid4()
    for index in range(8):
        at = datetime.now(timezone.utc) - timedelta(seconds=6 if index == 0 else 0)
        observation = handled(session_id, handled_at=at).model_copy(
            update={"route_group": "catalog" if index == 0 else "probe"},
        )
        assert record_handled_request(db, "web", observation, 60) is None
    assert snapshot(db, "web") == []


def test_soft_actions_routes_require_service_identity_and_use_server_scope(db, tmp_path, monkeypatch):
    token_file = tmp_path / "service-token"
    token = "unit-test-service-token-at-least-32-characters"
    token_file.write_text(token, encoding="utf-8")
    settings = Settings(
        firewall_mode="soft_actions", llm_enabled=False, llm_provider="disabled",
        service_control_service_id="test-service", service_control_token_file=str(token_file),
    )
    monkeypatch.setattr("backend.main.settings", settings)
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    url = "/api/v1/internal/service-controls"
    with TestClient(create_app()) as client:
        assert client.get(url).status_code == 401
        assert client.get(url, headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert client.post("/api/v1/internal/llm/verdicts", json={}).status_code == 404
        headers = {"Authorization": f"Bearer {token}"}
        payload = handled(uuid4()).model_dump(mode="json")
        response = client.post(f"{url}/observations", headers=headers, json={**payload, "service_id": "other"})
        assert response.status_code == 422
        assert client.post(f"{url}/observations", headers=headers, json=payload).status_code == 204
        directory = {
            "request_id": str(uuid4()), "session_id": payload["session_id"],
            "directory_version": "directory-v1", "served_at": datetime.now(timezone.utc).isoformat(),
            "path_keys": ["a" * 64],
        }
        publication_url = f"{url}/directory-publications"
        assert client.post(publication_url, json=directory).status_code == 401
        assert client.post(publication_url, headers=headers, json={**directory, "service_id": "other"}).status_code == 422
        assert client.post(publication_url, headers=headers, json=directory).status_code == 204
        assert db.scalar(select(DirectoryPublication)).service_id == "test-service"
        assert client.get(url, headers=headers).json() == []
