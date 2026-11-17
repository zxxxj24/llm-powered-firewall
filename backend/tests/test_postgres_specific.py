from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import UUID

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from backend.db.session import SessionLocal
from backend.models.security_event import SecurityEvent


def make_event(event_id: str, **overrides) -> SecurityEvent:
    values = {
        "event_id": event_id,
        "event_time": datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
        "source": "pytest-pg",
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
        "raw_data": {"nested": {"tags": ["a", "b"], "count": 2}, "unicode": "安全"},
        "normalized_data": {"items": [1, 2, 3], "ok": True},
    }
    values.update(overrides)
    return SecurityEvent(**values)


def test_postgres_column_types_and_nullability(db) -> None:
    types = dict(
        db.execute(
            text(
                "SELECT column_name, data_type FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = 'security_events'"
            )
        ).all()
    )
    assert types["id"] == "uuid"
    assert types["event_time"] == "timestamp with time zone"
    assert types["created_at"] == "timestamp with time zone"
    assert types["raw_data"] == "jsonb"
    assert types["normalized_data"] == "jsonb"

    nullability = dict(
        db.execute(
            text(
                "SELECT column_name, is_nullable FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = 'security_events'"
            )
        ).all()
    )
    assert nullability["event_id"] == "NO"
    assert nullability["event_time"] == "NO"
    assert nullability["source"] == "NO"
    assert nullability["event_type"] == "NO"
    assert nullability["severity"] == "NO"
    assert nullability["label"] == "NO"
    assert nullability["protocol"] == "YES"
    assert nullability["src_ip"] == "YES"
    assert nullability["dst_port"] == "YES"
    assert nullability["raw_data"] == "YES"
    assert nullability["normalized_data"] == "YES"


def test_uuid_jsonb_and_timestamptz_roundtrip(db) -> None:
    source_time = datetime(2026, 1, 1, 12, 30, tzinfo=timezone(timedelta(hours=8)))
    event = make_event("pg-types-1", event_time=source_time)
    db.add(event)
    db.commit()
    db.expire_all()

    loaded = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == "pg-types-1"))
    assert loaded is not None
    assert isinstance(loaded.id, UUID)
    assert loaded.raw_data == {
        "nested": {"tags": ["a", "b"], "count": 2},
        "unicode": "安全",
    }
    assert loaded.raw_data["nested"]["tags"] == ["a", "b"]
    assert loaded.normalized_data == {"items": [1, 2, 3], "ok": True}
    assert loaded.event_time.tzinfo is not None
    assert loaded.event_time.astimezone(timezone.utc) == source_time.astimezone(timezone.utc)
    assert loaded.created_at.tzinfo is not None


def test_severity_and_label_check_constraints(db) -> None:
    db.add(make_event("bad-severity", severity=11))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()

    db.add(make_event("bad-label", label="malicious"))
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback()

    db.add(make_event("valid-constraint-row", severity=10, label="unknown"))
    db.commit()
    assert db.scalar(select(func.count()).select_from(SecurityEvent)) == 1


def test_expected_indexes_exist(db) -> None:
    indexes = set(
        db.execute(
            text(
                "SELECT indexname FROM pg_indexes "
                "WHERE schemaname = current_schema() AND tablename = 'security_events'"
            )
        ).scalars()
    )
    expected = {
        "security_events_pkey",
        "ix_security_events_event_id",
        "ix_security_events_event_time",
        "ix_security_events_source",
        "ix_security_events_event_type",
        "ix_security_events_src_ip",
        "ix_security_events_severity",
        "ix_security_events_label",
        "ix_security_events_attack_type",
        "ix_security_events_label_event_time",
        "ix_security_events_src_ip_event_time",
        "ix_security_events_source_event_time",
    }
    assert expected.issubset(indexes), f"missing indexes: {expected - indexes}"


def test_commit_and_rollback_are_real_transactions() -> None:
    with SessionLocal() as session:
        session.add(make_event("tx-rollback"))
        session.flush()
        session.rollback()

    with SessionLocal() as session:
        assert session.scalar(select(func.count()).select_from(SecurityEvent)) == 0

    with SessionLocal() as session:
        session.add(make_event("tx-commit"))
        session.commit()

    with SessionLocal() as session:
        assert session.scalar(select(func.count()).select_from(SecurityEvent)) == 1


def test_concurrent_inserts() -> None:
    def insert_one(index: int) -> None:
        with SessionLocal() as session:
            session.add(
                make_event(
                    f"concurrent-{index:02d}",
                    event_time=datetime(2026, 1, 1, 12, index % 60, tzinfo=timezone.utc),
                )
            )
            session.commit()

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(insert_one, range(20)))

    with SessionLocal() as session:
        count = session.scalar(select(func.count()).select_from(SecurityEvent))
    assert count == 20
