"""Durable local spool for events that could not be written to PostgreSQL.

The spool is intentionally simple: one JSON-lines file per failed batch.  A
file is written with fsync and atomically renamed before the tailer offset is
advanced, so a crash cannot silently lose the source record.  Replay is safe
because event IDs are deterministic and the database insert uses
``ON CONFLICT DO NOTHING``.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from backend.models.security_event import SecurityEvent


def _serialize(value: Any) -> Any:
    if isinstance(value, datetime):
        return {"__type__": "datetime", "value": value.isoformat()}
    if isinstance(value, uuid.UUID):
        return {"__type__": "uuid", "value": str(value)}
    if isinstance(value, dict):
        return {str(key): _serialize(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_serialize(item) for item in value]
    return value


def _deserialize(value: Any) -> Any:
    if isinstance(value, dict):
        if value.get("__type__") == "datetime":
            return datetime.fromisoformat(str(value["value"]))
        if value.get("__type__") == "uuid":
            return uuid.UUID(str(value["value"]))
        return {key: _deserialize(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_deserialize(item) for item in value]
    return value


def event_to_row(event: SecurityEvent) -> dict[str, Any]:
    columns = SecurityEvent.__table__.columns
    row = {column.name: getattr(event, column.name, None) for column in columns}
    row["id"] = event.id or uuid.uuid4()
    # Let the database apply its server default instead of inserting NULL.
    if row.get("created_at") is None:
        row.pop("created_at", None)
    return row


def row_to_json(row: dict[str, Any]) -> str:
    return json.dumps(_serialize(row), ensure_ascii=False, sort_keys=True)


def row_from_json(text: str) -> dict[str, Any]:
    return _deserialize(json.loads(text))


class Spool:
    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def append(self, rows: Iterable[dict[str, Any]]) -> Path | None:
        materialized = list(rows)
        if not materialized:
            return None
        name = f"pending-{int(time.time() * 1000)}-{os.getpid()}-{uuid.uuid4().hex[:8]}.jsonl"
        temp = self.directory / f".{name}.tmp"
        final = self.directory / name
        with temp.open("w", encoding="utf-8") as handle:
            for row in materialized:
                handle.write(row_to_json(row) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, final)
        return final

    def pending_files(self) -> list[Path]:
        return sorted(
            path for path in self.directory.glob("pending-*.jsonl") if path.is_file()
        )

    def read(self, path: Path) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                text = line.strip()
                if text:
                    rows.append(row_from_json(text))
        return rows

    def remove(self, path: Path) -> None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass

    def count(self) -> int:
        return len(self.pending_files())
