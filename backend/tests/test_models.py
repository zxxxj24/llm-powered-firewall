from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy.exc import IntegrityError

from backend.models.security_event import SecurityEvent


def make_event(event_id: str = "evt-model-1", **overrides) -> SecurityEvent:
    values = {
        "event_id": event_id,
        "event_time": datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
        "source": "pytest",
        "event_type": "network_flow",
        "protocol": "TCP",
        "src_ip": "192.0.2.10",
        "src_port": 41000,
        "dst_ip": "198.51.100.20",
        "dst_port": 443,
        "direction": "outbound",
        "severity": 7,
        "label": "attack",
        "attack_type": "sql_injection",
        "raw_data": {"detail": "fixture"},
        "normalized_data": {"normalized": True},
    }
    values.update(overrides)
    return SecurityEvent(**values)


def test_security_event_create_read_delete(db) -> None:
    event = make_event()
    db.add(event)
    db.commit()
    db.refresh(event)

    assert isinstance(event.id, uuid.UUID)
    assert event.created_at is not None

    loaded = db.query(SecurityEvent).filter_by(event_id="evt-model-1").one()
    assert loaded.source == "pytest"
    assert loaded.raw_data == {"detail": "fixture"}
    assert loaded.label == "attack"

    db.delete(loaded)
    db.commit()
    assert db.query(SecurityEvent).filter_by(event_id="evt-model-1").one_or_none() is None


def test_event_id_unique_constraint(db) -> None:
    db.add(make_event("evt-duplicate"))
    db.commit()

    db.add(make_event("evt-duplicate"))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()


def test_jsonb_fields_are_nullable(db) -> None:
    db.add(make_event("evt-null-json", raw_data=None, normalized_data=None))
    db.commit()
    loaded = db.query(SecurityEvent).filter_by(event_id="evt-null-json").one()
    assert loaded.raw_data is None
    assert loaded.normalized_data is None
