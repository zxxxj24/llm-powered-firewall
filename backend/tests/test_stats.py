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


def test_threat_activity_groups_attack_and_unknown_behavior_and_keeps_empty_buckets(client, db):
    timestamp = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
    for index, (label, kind, age) in enumerate([
        ("attack", "waf_rejection", 0), ("unknown", "behavior_anomaly", 0),
        ("normal", "http_request", 0), ("attack", "waf_rejection", 25),
    ]):
        db.add(SecurityEvent(event_id=f"trend-{index}", event_time=timestamp - timedelta(hours=age),
                             source="coraza" if kind == "waf_rejection" else "pytest",
                             event_type=kind, label=label, severity=8 if index == 0 else 5,
                             attack_type="sql_injection" if label == "attack" else None))
    db.commit()

    result = client.get("/api/v1/stats/threat-activity", params={"window": "24h"}).json()
    assert len(result["buckets"]) == 24
    assert result["attack_types"] == {"sql_injection": 1}
    assert result["attack_sources"] == {"coraza": 1}
    assert result["by_severity"]["8"] == 1
    assert result["by_severity"]["5"] == 2
    assert set(result["by_severity"]) == {str(i) for i in range(11)}
    assert result["total_events"] == 3 and result["high_severity_attacks"] == 1
    assert result["buckets"][-2]["attacks"] == result["buckets"][-2]["behavioral_alerts"] == 1
    assert result["buckets"][-2]["waf_rejections"] == 1
    assert result["buckets"][-1]["attacks"] == 0
    assert client.get("/api/v1/stats/threat-activity", params={"window": "7d"}).json()["attack_types"] == {"sql_injection": 2}
    assert client.get("/api/v1/stats/threat-activity", params={"window": "7d"}).json()["by_severity"]["5"] == 3
    assert len(client.get("/api/v1/stats/threat-activity", params={"window": "30d"}).json()["buckets"]) == 30
