#!/usr/bin/env python3
"""Realtime engine-log collector.

This process is deliberately outside the packet-forwarding path.  It tails the
local Suricata EVE, Zeek JSON and Coraza audit logs, writes idempotent
SecurityEvent rows to PostgreSQL and falls back to a durable local spool when
the database is unavailable.  Suricata keeps forwarding even if this process is
stopped, because no data-plane component waits for it.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sqlalchemy.dialects.postgresql import insert as pg_insert  # noqa: E402

from backend.db.session import SessionLocal  # noqa: E402
from backend.models.security_event import SecurityEvent  # noqa: E402
from backend.policy.analysis import queue_pending_analysis  # noqa: E402
from backend.realtime.records import (  # noqa: E402
    EventMeta,
    coraza_event,
    suricata_direction,
    suricata_event,
    zeek_event,
    zeek_traffic_direction,
)
from backend.realtime.spool import Spool, event_to_row  # noqa: E402
from backend.realtime.tailer import TailState, read_new_lines  # noqa: E402


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class SourceConfig:
    name: str
    path: str
    parser: str
    filename: str | None = None
    ingress_interface: str | None = None
    traffic_direction: str | None = None
    ingest_flow: bool = False
    interface_direction: dict[str, str] | None = None


class Collector:
    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.sources = [SourceConfig(**item) for item in config.get("sources", [])]
        self.local_networks = list(config.get("local_networks", []))
        self.spool = Spool(config.get("spool_dir", "/var/lib/phase3/event-spool"))
        self.state_file = Path(config.get("state_file", "/var/lib/phase3/event-collector-state.json"))
        self.status_file = Path(config.get("status_file", "/var/lib/phase3/event-collector-status.json"))
        self.batch_size = int(config.get("batch_size", 200))
        self.poll_interval = float(config.get("poll_interval_seconds", 0.5))
        self.states: dict[str, TailState] = {}
        self.stats = {
            "events_ingested": 0,
            "events_spooled": 0,
            "parse_errors": 0,
            "last_error": None,
            "batches": 0,
            "replayed_files": 0,
        }
        self._load_state()

    def _load_state(self) -> None:
        stored: dict[str, Any] = {}
        try:
            if self.state_file.is_file():
                stored = json.loads(self.state_file.read_text(encoding="utf-8")).get("sources", {})
        except (OSError, ValueError):
            stored = {}
        for source in self.sources:
            raw = stored.get(source.name)
            if raw and raw.get("path") == source.path:
                self.states[source.name] = TailState.from_dict(raw)
            else:
                self.states[source.name] = TailState(path=source.path)

    def _save_state(self) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at": _now().isoformat(),
            "sources": {name: state.to_dict() for name, state in self.states.items()},
        }
        temp = self.state_file.with_suffix(".tmp")
        temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(temp, self.state_file)

    def _save_status(self) -> None:
        self.status_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            **self.stats,
            "updated_at": _now().isoformat(),
            "spool_pending_files": self.spool.count(),
            "sources": {
                name: {
                    **state.to_dict(),
                    "exists": Path(state.path).is_file(),
                }
                for name, state in self.states.items()
            },
        }
        temp = self.status_file.with_suffix(".tmp")
        temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(temp, self.status_file)

    def _write_rows(self, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        with SessionLocal() as db:
            statement = (
                pg_insert(SecurityEvent.__table__)
                .values(rows)
                .on_conflict_do_nothing(index_elements=["event_id"])
            )
            db.execute(statement)
            db.flush()
            queue_pending_analysis(db)
            db.commit()

    def replay_spool(self) -> int:
        replayed = 0
        for path in self.spool.pending_files():
            try:
                rows = self.spool.read(path)
                self._write_rows(rows)
                self.spool.remove(path)
                replayed += len(rows)
                self.stats["replayed_files"] += 1
            except Exception as exc:  # noqa: BLE001 - database may still be down
                self.stats["last_error"] = f"spool replay failed: {type(exc).__name__}: {exc}"
                break
        return replayed

    def _build_events(self, source: SourceConfig, state: TailState) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        ingest_time = _now()
        for line_number, offset, text in read_new_lines(state):
            try:
                record = json.loads(text)
                if not isinstance(record, dict):
                    raise ValueError("record is not an object")
            except ValueError as exc:
                self.stats["parse_errors"] += 1
                self.stats["last_error"] = f"{source.name}:{line_number}: {exc}"
                continue

            meta = EventMeta(
                collector="realtime",
                ingest_time=ingest_time,
                ingress_interface=source.ingress_interface,
                traffic_direction=source.traffic_direction,
                raw_ref=f"{source.path}#L{line_number}",
            )
            try:
                if source.parser == "suricata":
                    in_iface = str(record.get("in_iface") or "")
                    meta.ingress_interface = in_iface or source.ingress_interface
                    meta.traffic_direction = suricata_direction(
                        record, source.interface_direction or {}
                    )
                    event = suricata_event(
                        record,
                        offset=offset,
                        raw_line=text,
                        file_key=source.name,
                        index=line_number - 1,
                        meta=meta,
                        ingest_flow=source.ingest_flow,
                    )
                elif source.parser == "zeek":
                    filename = source.filename or Path(source.path).name
                    meta.traffic_direction = zeek_traffic_direction(record, self.local_networks)
                    event = zeek_event(
                        record,
                        filename=filename,
                        offset=offset,
                        raw_line=text,
                        file_key=source.name,
                        index=line_number - 1,
                        meta=meta,
                    )
                elif source.parser == "coraza":
                    event = coraza_event(
                        record,
                        offset=offset,
                        raw_line=text,
                        file_key=source.name,
                        index=line_number - 1,
                        meta=meta,
                    )
                else:
                    raise ValueError(f"unknown parser: {source.parser}")
            except Exception as exc:  # noqa: BLE001 - keep tailing other records
                self.stats["parse_errors"] += 1
                self.stats["last_error"] = f"{source.name}:{line_number}: {type(exc).__name__}: {exc}"
                continue
            if event is not None:
                rows.append(event_to_row(event))
        return rows

    def collect_once(self) -> int:
        total = 0
        for source in self.sources:
            state = self.states[source.name]
            before = (state.offset, state.line_number)
            rows = self._build_events(source, state)
            if not rows:
                self._save_state()
                continue
            try:
                self._write_rows(rows)
                total += len(rows)
                self.stats["events_ingested"] += len(rows)
            except Exception as exc:  # noqa: BLE001 - spool and keep forwarding
                try:
                    self.spool.append(rows)
                    total += len(rows)
                    self.stats["events_spooled"] += len(rows)
                    self.stats["last_error"] = f"database write failed, spooled: {type(exc).__name__}: {exc}"
                except Exception as spool_exc:  # noqa: BLE001
                    state.offset, state.line_number = before
                    self.stats["last_error"] = (
                        f"database and spool both failed: {type(exc).__name__}: {exc}; "
                        f"{type(spool_exc).__name__}: {spool_exc}"
                    )
            self._save_state()
        self.stats["batches"] += 1
        self._save_status()
        return total

    def run_forever(self) -> None:
        running = True

        def stop(_signum, _frame):
            nonlocal running
            running = False

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        self._save_status()
        while running:
            try:
                self.collect_once()
                self.replay_spool()
            except Exception as exc:  # noqa: BLE001 - control plane must not die silently
                self.stats["last_error"] = f"{type(exc).__name__}: {exc}"
                self._save_status()
            time.sleep(self.poll_interval)


def load_config(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError("collector config must be a JSON object")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase-3 realtime event collector")
    parser.add_argument(
        "--config",
        default=os.environ.get("PHASE3_COLLECTOR_CONFIG", "gateway/event-collector/config.json"),
    )
    parser.add_argument("--once", action="store_true", help="collect one batch and exit")
    parser.add_argument("--reset-offsets", action="store_true", help="ignore saved offsets")
    args = parser.parse_args()

    config = load_config(args.config)
    if args.reset_offsets:
        state_file = Path(config.get("state_file", ""))
        if state_file.is_file():
            state_file.unlink()
    collector = Collector(config)
    if args.once:
        collector.collect_once()
        collector.replay_spool()
        collector._save_status()
        print(json.dumps(collector.stats, ensure_ascii=False))
        return 0
    collector.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
