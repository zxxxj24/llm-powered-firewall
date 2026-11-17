from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select

from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.policy.analysis import queue_pending_analysis


def _event(event_id: str, route: str, confidence: float) -> SecurityEvent:
    return SecurityEvent(
        event_id=event_id,
        event_time=datetime(2026, 11, 16, 12, 0, tzinfo=timezone.utc),
        source="suricata",
        event_type="ids_alert",
        severity=8,
        label="attack",
        attack_type="sql_injection",
        action="alert",
        verdict="unknown",
        confidence=confidence,
        decision_route=route,
        analysis_status="not_required",
        normalized_data={"engine": "suricata", "assessment": "signature_alert"},
    )


def test_low_confidence_event_is_queued_once(db) -> None:
    event = _event("test:low:1", "llm_review", 0.6)
    db.add(event)
    db.commit()

    assert queue_pending_analysis(db) == 1
    db.commit()
    db.refresh(event)
    assert event.analysis_status == "queued"

    assert queue_pending_analysis(db) == 0
    count = db.scalar(select(func.count()).select_from(AnalysisRequest))
    assert count == 1


def test_auto_block_and_record_events_are_not_queued(db) -> None:
    db.add_all(
        [
            _event("test:auto:1", "auto_block", 0.95),
            _event("test:record:1", "record", 0.05),
        ]
    )
    db.commit()

    assert queue_pending_analysis(db) == 0
    assert db.scalar(select(func.count()).select_from(AnalysisRequest)) == 0


def test_analysis_api_lists_queued_requests(client, db) -> None:
    db.add(_event("test:api:1", "llm_review", 0.7))
    db.commit()
    queue_pending_analysis(db)
    db.commit()

    response = client.get("/api/v1/analysis/requests")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["items"][0]["event_id"] == "test:api:1"
    assert body["items"][0]["status"] == "queued"
    assert body["items"][0]["confidence"] == 0.7
