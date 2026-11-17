#!/usr/bin/env python3
"""Phase-1 unified-event verification using the existing adapters.

The script parses the offline Suricata/Zeek output and the existing Coraza
fixture, inserts the resulting SecurityEvent rows into the isolated Phase-1 DB,
checks idempotency, and exercises the existing events API via TestClient.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import uuid
from collections import Counter
from pathlib import Path

DB_URL = "postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/llm_firewall_phase1"
os.environ["DATABASE_URL"] = DB_URL
os.environ.setdefault("POLICY_WHITELIST", "127.0.0.0/8")

from sqlalchemy import func, select, text  # noqa: E402
from sqlalchemy.dialects.postgresql import insert as pg_insert  # noqa: E402

from backend.db.session import SessionLocal  # noqa: E402
from backend.detection.adapters import parse_coraza, parse_suricata, parse_zeek  # noqa: E402
from backend.models.security_event import SecurityEvent  # noqa: E402
from backend.realtime.spool import event_to_row  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence" / "phase1"


def collect_events() -> list:
    events = []
    events.extend(parse_suricata(EVID / "suricata" / "mixed", str(uuid.uuid4())).events)
    events.extend(parse_suricata(EVID / "suricata" / "tls", str(uuid.uuid4())).events)
    events.extend(parse_zeek(EVID / "zeek" / "mixed", str(uuid.uuid4())).events)
    events.extend(parse_zeek(EVID / "zeek" / "tls", str(uuid.uuid4())).events)
    with tempfile.TemporaryDirectory() as temp:
        temp_path = Path(temp)
        shutil.copy(
            ROOT / "backend" / "tests" / "fixtures" / "phase2" / "coraza_audit.jsonl",
            temp_path / "audit.log",
        )
        events.extend(parse_coraza(temp_path, str(uuid.uuid4()), 403, "GET", "/").events)
    return events


def count_events() -> int:
    with SessionLocal() as db:
        return int(db.scalar(select(func.count()).select_from(SecurityEvent)) or 0)


def insert_events(events: list) -> int:
    before = count_events()
    rows = [event_to_row(event) for event in events]
    with SessionLocal() as db:
        statement = (
            pg_insert(SecurityEvent.__table__)
            .values(rows)
            .on_conflict_do_nothing(index_elements=["event_id"])
        )
        db.execute(statement)
        db.commit()
    return count_events() - before


def main() -> int:
    EVID.mkdir(parents=True, exist_ok=True)
    with SessionLocal() as db:
        db.execute(text("delete from security_events"))
        db.commit()
    events = collect_events()
    inserted = insert_events(events)
    inserted_again = insert_events(events)

    with SessionLocal() as db:
        total = db.scalar(select(func.count()).select_from(SecurityEvent)) or 0
        duplicates = db.execute(
            text(
                "select event_id, count(*) as n from security_events "
                "group by event_id having count(*) > 1"
            )
        ).all()
        by_source = dict(db.execute(text("select source, count(*) from security_events group by source")).all())
        by_label = dict(db.execute(text("select label, count(*) from security_events group by label")).all())
        by_type = dict(
            db.execute(text("select event_type, count(*) from security_events group by event_type")).all()
        )
        missing_raw = db.scalar(
            select(func.count()).select_from(SecurityEvent).where(SecurityEvent.raw_data.is_(None))
        ) or 0

    from fastapi.testclient import TestClient
    from backend.main import app

    with TestClient(app) as client:
        api = client.get("/api/v1/events", params={"page_size": 5, "source": "suricata"})
        api_payload = api.json()
        one_id = api_payload["items"][0]["event_id"] if api_payload.get("items") else None
        one = client.get(f"/api/v1/events/{one_id}") if one_id else None

    payload = {
        "adapter_event_count": len(events),
        "inserted_first": inserted,
        "inserted_second": inserted_again,
        "total_events_in_db": total,
        "duplicate_event_ids": [dict(row._mapping) for row in duplicates],
        "by_source": by_source,
        "by_label": by_label,
        "by_event_type": by_type,
        "events_missing_raw_data": int(missing_raw),
        "adapter_source_counts": dict(Counter(event.source for event in events)),
        "adapter_label_counts": dict(Counter(event.label for event in events)),
        "api": {
            "status": api.status_code,
            "total_suricata": api_payload.get("total"),
            "returned": len(api_payload.get("items", [])),
            "one_status": one.status_code if one is not None else None,
            "one_event_id": one_id,
        },
        "notes": [
            "The second insert is an idempotency check: duplicate event_id rows are ignored.",
            "Coraza events come from an existing fixture; no new Coraza request was made by this script.",
            "This validates adapter/API/database mapping, not real network forwarding.",
        ],
    }
    (EVID / "unified_events_report.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
