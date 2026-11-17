"""Step 2: bounded read-only tool layer.

Every test here pins one *bound*: a row cap, a time window, a path allow-list or
an audit line.  The point of Step 2 is that the LLM-facing layer cannot ask for
unbounded access.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from backend.llm.tools import (
    MAX_QUERY_ROWS,
    MAX_TIMELINE_MINUTES,
    PlatformTools,
    ToolRejected,
)
from backend.models.security_event import SecurityEvent

BASE = datetime(2026, 11, 17, 12, 0, tzinfo=timezone.utc)


def _event(
    event_id: str,
    *,
    minute: int = 0,
    src_ip: str = "10.0.0.2",
    dst_ip: str = "203.0.113.10",
    raw_ref: str | None = None,
    raw_index: int | None = None,
) -> SecurityEvent:
    return SecurityEvent(
        event_id=event_id,
        event_time=BASE + timedelta(minutes=minute),
        source="suricata",
        event_type="ids_alert",
        severity=8,
        label="attack",
        attack_type="sql_injection",
        action="alert",
        verdict="unknown",
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=40000,
        dst_port=80,
        protocol="TCP",
        confidence=0.6,
        event_confidence=0.6,
        decision_route="llm_review",
        analysis_status="queued",
        raw_ref=raw_ref,
        raw_data={"raw_file": "eve.json", "raw_record_index": raw_index},
    )


def test_get_event_returns_native_identifiers(db, tmp_path) -> None:
    db.add(_event("evt:tool:1"))
    db.commit()

    tools = PlatformTools(db, data_root=tmp_path)
    result = tools.get_event("evt:tool:1")
    assert result["event_id"] == "evt:tool:1"
    assert result["event_confidence"] == 0.6
    assert result["decision_route"] == "llm_review"


def test_get_event_rejects_path_shaped_identifier(db, tmp_path) -> None:
    tools = PlatformTools(db, data_root=tmp_path)
    with pytest.raises(ToolRejected) as excinfo:
        tools.get_event("../../etc/passwd")
    assert excinfo.value.code == "invalid_identifier"


def test_query_rows_are_capped(db, tmp_path) -> None:
    db.add_all([_event(f"evt:cap:{i}", minute=i) for i in range(5)])
    db.commit()
    tools = PlatformTools(db, data_root=tmp_path)

    result = tools.query_events(limit=3)
    assert result["count"] == 3
    assert result["limit"] == 3
    assert result["truncated"] is True

    with pytest.raises(ToolRejected) as excinfo:
        tools.query_events(limit=MAX_QUERY_ROWS + 1)
    assert excinfo.value.code == "invalid_limit"


def test_query_rejects_invalid_ip_and_oversized_window(db, tmp_path) -> None:
    tools = PlatformTools(db, data_root=tmp_path)

    with pytest.raises(ToolRejected) as excinfo:
        tools.query_events(src_ip="not-an-ip")
    assert excinfo.value.code == "invalid_ip"

    with pytest.raises(ToolRejected) as excinfo:
        tools.query_events(start=BASE - timedelta(days=30), end=BASE)
    assert excinfo.value.code == "window_too_large"

    with pytest.raises(ToolRejected) as excinfo:
        tools.query_events(start=BASE, end=BASE)
    assert excinfo.value.code == "invalid_window"


def test_query_filters_are_and_combined(db, tmp_path) -> None:
    db.add_all(
        [
            _event("evt:f:1", src_ip="10.0.0.2"),
            _event("evt:f:2", src_ip="10.0.0.3"),
        ]
    )
    db.commit()
    tools = PlatformTools(db, data_root=tmp_path)

    result = tools.query_events(src_ip="10.0.0.2")
    assert [item["event_id"] for item in result["items"]] == ["evt:f:1"]


def test_timeline_buckets_and_rejects_oversized_window(db, tmp_path) -> None:
    now = datetime.now(timezone.utc)
    db.add(_event("evt:tl:1"))
    db.commit()
    # event_time is fixed in the past, so re-point it at "now" for the window.
    row = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == "evt:tl:1"))
    row.event_time = now - timedelta(minutes=5)
    db.commit()

    tools = PlatformTools(db, data_root=tmp_path)
    result = tools.get_timeline("10.0.0.2", window_minutes=30)
    assert result["total"] == 1
    assert result["buckets"][0]["count"] == 1
    assert result["buckets"][0]["by_source"] == {"suricata": 1}

    with pytest.raises(ToolRejected) as excinfo:
        tools.get_timeline("10.0.0.2", window_minutes=MAX_TIMELINE_MINUTES + 1)
    assert excinfo.value.code == "window_too_large"


def test_evidence_is_bounded_and_scoped(db, tmp_path) -> None:
    raw = tmp_path / "raw"
    raw.mkdir()
    evidence = raw / "eve.json"
    evidence.write_text(
        "\n".join(json.dumps({"i": i}) for i in range(10)) + "\n", encoding="utf-8"
    )
    db.add(_event("evt:ev:1", raw_ref="raw/eve.json#L4", raw_index=4))
    db.commit()

    tools = PlatformTools(db, data_root=tmp_path)
    result = tools.get_evidence("evt:ev:1")
    assert result["line_index"] == 4
    assert any('"i": 4' in line for line in result["lines"])
    assert len(result["lines"]) <= 11


def test_evidence_outside_allowed_root_is_rejected(db, tmp_path) -> None:
    db.add(_event("evt:ev:2", raw_ref="../../escape.json#L1", raw_index=1))
    db.commit()

    tools = PlatformTools(db, data_root=tmp_path)
    with pytest.raises(ToolRejected) as excinfo:
        tools.get_evidence("evt:ev:2")
    assert excinfo.value.code == "evidence_out_of_scope"


def test_missing_evidence_reports_unavailable(db, tmp_path) -> None:
    db.add(_event("evt:ev:3", raw_ref="raw/missing.json#L1", raw_index=1))
    db.commit()

    tools = PlatformTools(db, data_root=tmp_path)
    with pytest.raises(ToolRejected) as excinfo:
        tools.get_evidence("evt:ev:3")
    assert excinfo.value.code == "evidence_unavailable"


def test_every_call_is_audited(db, tmp_path, caplog) -> None:
    db.add(_event("evt:audit:1"))
    db.commit()
    tools = PlatformTools(db, data_root=tmp_path)

    with caplog.at_level("INFO", logger="llm.tools.audit"):
        tools.get_event("evt:audit:1")
        with pytest.raises(ToolRejected):
            tools.query_events(limit=MAX_QUERY_ROWS + 1)

    records = [r for r in caplog.records if r.name == "llm.tools.audit"]
    outcomes = [json.loads(r.getMessage())["outcome"] for r in records]
    assert "ok" in outcomes
    assert "rejected:invalid_limit" in outcomes
