from __future__ import annotations

from fastapi.testclient import TestClient


def test_health(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["version"] == "0.3.0"
    assert body["environment"] == "test"
    assert body["uptime_seconds"] >= 0
    assert response.headers["X-Request-ID"]


def test_ready_database_connected(client: TestClient) -> None:
    response = client.get("/api/v1/ready")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["database"] == "connected"


def test_ready_database_failure() -> None:
    from fastapi.testclient import TestClient

    from backend.db.session import get_db
    from backend.main import app

    class BrokenSession:
        def execute(self, *args, **kwargs):
            from sqlalchemy.exc import OperationalError

            raise OperationalError("SELECT 1", {}, Exception("db down"))

    def broken_db():
        yield BrokenSession()

    app.dependency_overrides[get_db] = broken_db
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/ready")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 503
    assert response.json()["status"] == "not_ready"
    assert response.json()["database"] == "disconnected"
    text = response.text.lower()
    assert "password" not in text
    assert "postgresql" not in text
    assert "traceback" not in text


def test_events_database_failure_is_generic() -> None:
    from sqlalchemy.exc import OperationalError

    from backend.db.session import get_db
    from backend.main import app

    class BrokenSession:
        def scalar(self, *args, **kwargs):
            raise OperationalError("SELECT", {}, Exception("db down"))

    def broken_db():
        yield BrokenSession()

    app.dependency_overrides[get_db] = broken_db
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/events")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 503
    payload = response.json()
    assert payload["error"]["code"] == "database_unavailable"
    assert payload["error"]["message"] == "Database operation failed"
    text = response.text.lower()
    assert "password" not in text
    assert "postgresql" not in text
    assert "traceback" not in text
