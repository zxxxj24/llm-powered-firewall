from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from backend.models.security_event import SecurityEvent


def _add_event(db, index: int, label: str, severity: int) -> None:
    db.add(
        SecurityEvent(
            event_id=f"evt-stats-{index:03d}",
            event_time=datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=index),
            source="pytest",
            event_type="http_request",
            protocol="TCP",
            severity=severity,
            label=label,
            attack_type="sql_injection" if label == "attack" else None,
        )
    )


def test_overview_empty_database_returns_zero(client: TestClient) -> None:
    response = client.get("/api/v1/stats/overview")
    assert response.status_code == 200
    body = response.json()
    assert body["total_events"] == 0
    assert body["normal_events"] == 0
    assert body["attack_events"] == 0
    assert body["unknown_events"] == 0
    assert body["recent_events"] == []
    assert body["by_event_type"] == {}
    assert set(body["by_severity"].keys()) == {str(i) for i in range(11)}
    assert all(value == 0 for value in body["by_severity"].values())


def test_overview_real_counts(client: TestClient, db) -> None:
    for index in range(3):
        _add_event(db, index, "normal", 0)
    _add_event(db, 3, "attack", 8)
    _add_event(db, 4, "attack", 6)
    _add_event(db, 5, "unknown", 4)
    db.commit()

    response = client.get("/api/v1/stats/overview")
    assert response.status_code == 200
    body = response.json()
    assert body["total_events"] == 6
    assert body["normal_events"] == 3
    assert body["attack_events"] == 2
    assert body["unknown_events"] == 1
    assert body["by_severity"]["8"] == 1
    assert body["by_severity"]["6"] == 1
    assert body["by_event_type"]["http_request"] == 6
    assert len(body["recent_events"]) == 5
    assert body["recent_events"][0]["event_id"] == "evt-stats-005"
