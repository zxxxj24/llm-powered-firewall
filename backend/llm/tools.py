"""Bounded, read-only platform tools for LLM analysis.

These are the *only* way an LLM-facing component may inspect the platform.  The
design rules are deliberate:

- **read-only**: there is no tool that creates a policy, touches the data plane
  or executes anything;
- **bounded**: every query has a hard row cap, a hard time window and a hard
  byte cap for evidence; a caller cannot ask for "everything";
- **no injection surface**: filters are built with SQLAlchemy expressions, never
  string SQL.  Identifiers are validated against a strict character set and
  evidence paths must resolve inside an allow-listed root;
- **audited**: every call emits one structured line, including rejections.

Nothing here decides whether traffic is blocked.  A tool result is evidence.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from sqlalchemy import or_, select

from backend.core.logging import get_logger
from backend.models.detection_task import DetectionTask
from backend.models.security_event import SecurityEvent

audit_logger = get_logger("llm.tools.audit")

MAX_QUERY_ROWS = 50
DEFAULT_QUERY_ROWS = 20
MAX_QUERY_WINDOW = timedelta(days=7)
MAX_TIMELINE_MINUTES = 24 * 60
MAX_TIMELINE_ROWS = 500
MAX_EVIDENCE_BYTES = 64 * 1024
MAX_EVIDENCE_CONTEXT = 5

_IDENTIFIER = re.compile(r"^[A-Za-z0-9:._\-]{1,128}$")
_PROTOCOLS = {"tcp", "udp", "icmp", "icmpv6", "any", "other"}


class ToolRejected(Exception):
    """A tool call was refused; the caller gets a stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class PlatformTools:
    """Read-only event/evidence/timeline access with explicit bounds."""

    def __init__(self, db, *, data_root: str | Path | None = None) -> None:
        from backend.core.config import get_settings

        settings = get_settings()
        self.db = db
        self.data_root = Path(data_root or settings.data_root).resolve()
        self.allowed_roots = [self.data_root, Path("/var/log").resolve()]

    # -- audit -------------------------------------------------------------

    def _audit(self, tool: str, params: dict[str, Any], outcome: str, detail: Any = None) -> None:
        audit_logger.info(
            json.dumps(
                {
                    "ts": _utcnow().isoformat(),
                    "tool": tool,
                    "params": params,
                    "outcome": outcome,
                    "detail": detail,
                },
                ensure_ascii=False,
                default=str,
            )
        )

    # -- validation helpers -------------------------------------------------

    @staticmethod
    def _identifier(value: Any, field: str) -> str:
        if not isinstance(value, str) or not _IDENTIFIER.match(value):
            raise ToolRejected("invalid_identifier", f"{field} must match [A-Za-z0-9:._-]{{1,128}}")
        return value

    @staticmethod
    def _optional_ip(value: Any, field: str) -> str | None:
        if value in (None, ""):
            return None
        try:
            return str(ip_address(str(value)))
        except ValueError as exc:
            raise ToolRejected("invalid_ip", f"{field} must be a valid IP address") from exc

    @staticmethod
    def _optional_port(value: Any, field: str) -> int | None:
        if value in (None, ""):
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ToolRejected("invalid_port", f"{field} must be an integer")
        if not 0 <= value <= 65535:
            raise ToolRejected("invalid_port", f"{field} must be within 0..65535")
        return value

    @staticmethod
    def _optional_text(value: Any, field: str, limit: int = 64) -> str | None:
        if value in (None, ""):
            return None
        if not isinstance(value, str):
            raise ToolRejected("invalid_text", f"{field} must be a string")
        text = value.strip()
        if not text or len(text) > limit or any(ch in text for ch in "\r\n\x00"):
            raise ToolRejected("invalid_text", f"{field} must be 1..{limit} printable chars")
        return text

    @staticmethod
    def _limit(value: Any, *, default: int = DEFAULT_QUERY_ROWS) -> int:
        if value in (None, ""):
            return default
        if isinstance(value, bool) or not isinstance(value, int):
            raise ToolRejected("invalid_limit", "limit must be an integer")
        if value < 1 or value > MAX_QUERY_ROWS:
            raise ToolRejected("invalid_limit", f"limit must be within 1..{MAX_QUERY_ROWS}")
        return value

    @staticmethod
    def _aware(value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)

    # -- tools --------------------------------------------------------------

    def get_event(self, event_id: str) -> dict[str, Any]:
        """Return one event with its native identifiers and routing decision."""
        params = {"event_id": event_id}
        try:
            key = self._identifier(event_id, "event_id")
            row = self.db.scalar(
                select(SecurityEvent).where(SecurityEvent.event_id == key)
            )
            if row is None:
                raise ToolRejected("event_not_found", f"event {key!r} does not exist")
            result = {
                "event_id": row.event_id,
                "event_time": row.event_time,
                "source": row.source,
                "event_type": row.event_type,
                "label": row.label,
                "attack_type": row.attack_type,
                "severity": row.severity,
                "action": row.action,
                "verdict": row.verdict,
                "src_ip": row.src_ip,
                "src_port": row.src_port,
                "dst_ip": row.dst_ip,
                "dst_port": row.dst_port,
                "protocol": row.protocol,
                "ingress_interface": row.ingress_interface,
                "traffic_direction": row.traffic_direction,
                "event_confidence": row.event_confidence,
                "decision_route": row.decision_route,
                "analysis_status": row.analysis_status,
                "suricata_flow_id": row.suricata_flow_id,
                "zeek_uid": row.zeek_uid,
                "coraza_transaction_id": row.coraza_transaction_id,
                "raw_ref": row.raw_ref,
            }
        except ToolRejected as exc:
            self._audit("get_event", params, f"rejected:{exc.code}")
            raise
        self._audit("get_event", params, "ok")
        return result

    def query_events(
        self,
        *,
        start: datetime | None = None,
        end: datetime | None = None,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        src_port: int | None = None,
        dst_port: int | None = None,
        protocol: str | None = None,
        event_type: str | None = None,
        source: str | None = None,
        suricata_flow_id: str | None = None,
        zeek_uid: str | None = None,
        coraza_transaction_id: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Bounded event search.  Never returns more than ``MAX_QUERY_ROWS``."""
        params = {
            "start": start,
            "end": end,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "event_type": event_type,
            "source": source,
            "suricata_flow_id": suricata_flow_id,
            "zeek_uid": zeek_uid,
            "coraza_transaction_id": coraza_transaction_id,
            "limit": limit,
        }
        try:
            bounded = self._limit(limit)
            start_aware = self._aware(start)
            end_aware = self._aware(end)
            if start_aware and end_aware and end_aware <= start_aware:
                raise ToolRejected("invalid_window", "end must be after start")
            if start_aware and end_aware and (end_aware - start_aware) > MAX_QUERY_WINDOW:
                raise ToolRejected(
                    "window_too_large",
                    f"window must not exceed {MAX_QUERY_WINDOW.days} days",
                )

            filters = []
            if start_aware:
                filters.append(SecurityEvent.event_time >= start_aware)
            if end_aware:
                filters.append(SecurityEvent.event_time <= end_aware)
            src = self._optional_ip(src_ip, "src_ip")
            dst = self._optional_ip(dst_ip, "dst_ip")
            if src:
                filters.append(SecurityEvent.src_ip == src)
            if dst:
                filters.append(SecurityEvent.dst_ip == dst)
            sport = self._optional_port(src_port, "src_port")
            dport = self._optional_port(dst_port, "dst_port")
            if sport is not None:
                filters.append(SecurityEvent.src_port == sport)
            if dport is not None:
                filters.append(SecurityEvent.dst_port == dport)

            proto = self._optional_text(protocol, "protocol", 16)
            if proto:
                lowered = proto.lower()
                if lowered not in _PROTOCOLS:
                    raise ToolRejected("invalid_protocol", f"protocol must be one of {sorted(_PROTOCOLS)}")
                if lowered != "any":
                    filters.append(SecurityEvent.protocol == lowered.upper())

            etype = self._optional_text(event_type, "event_type")
            if etype:
                filters.append(SecurityEvent.event_type == etype)
            src_kind = self._optional_text(source, "source", 32)
            if src_kind:
                filters.append(SecurityEvent.source == src_kind)

            for column, raw, name in (
                (SecurityEvent.suricata_flow_id, suricata_flow_id, "suricata_flow_id"),
                (SecurityEvent.zeek_uid, zeek_uid, "zeek_uid"),
                (SecurityEvent.coraza_transaction_id, coraza_transaction_id, "coraza_transaction_id"),
            ):
                value = self._optional_text(raw, name, 64)
                if value:
                    filters.append(column == value)

            rows = list(
                self.db.scalars(
                    select(SecurityEvent)
                    .where(*filters)
                    .order_by(SecurityEvent.event_time.desc())
                    .limit(bounded)
                ).all()
            )
            result = {
                "count": len(rows),
                "limit": bounded,
                "truncated": len(rows) == bounded,
                "items": [
                    {
                        "event_id": row.event_id,
                        "event_time": row.event_time,
                        "source": row.source,
                        "event_type": row.event_type,
                        "label": row.label,
                        "severity": row.severity,
                        "src_ip": row.src_ip,
                        "dst_ip": row.dst_ip,
                        "src_port": row.src_port,
                        "dst_port": row.dst_port,
                        "protocol": row.protocol,
                        "event_confidence": row.event_confidence,
                        "decision_route": row.decision_route,
                    }
                    for row in rows
                ],
            }
        except ToolRejected as exc:
            self._audit("query_events", params, f"rejected:{exc.code}")
            raise
        self._audit("query_events", params, "ok", {"count": len(rows)})
        return result

    def get_timeline(
        self,
        ip: str,
        *,
        window_minutes: int = 60,
    ) -> dict[str, Any]:
        """Per-minute event counts for one address, within a bounded window."""
        params = {"ip": ip, "window_minutes": window_minutes}
        try:
            address = self._optional_ip(ip, "ip")
            if address is None:
                raise ToolRejected("invalid_ip", "ip is required")
            if isinstance(window_minutes, bool) or not isinstance(window_minutes, int):
                raise ToolRejected("invalid_window", "window_minutes must be an integer")
            if not 1 <= window_minutes <= MAX_TIMELINE_MINUTES:
                raise ToolRejected(
                    "window_too_large",
                    f"window_minutes must be within 1..{MAX_TIMELINE_MINUTES}",
                )

            end = _utcnow()
            start = end - timedelta(minutes=window_minutes)
            rows = list(
                self.db.scalars(
                    select(SecurityEvent)
                    .where(
                        SecurityEvent.event_time >= start,
                        SecurityEvent.event_time <= end,
                        or_(
                            SecurityEvent.src_ip == address,
                            SecurityEvent.dst_ip == address,
                        ),
                    )
                    .order_by(SecurityEvent.event_time.asc())
                    .limit(MAX_TIMELINE_ROWS)
                ).all()
            )
            buckets: dict[str, dict[str, Any]] = defaultdict(
                lambda: {"count": 0, "by_source": defaultdict(int), "by_route": defaultdict(int)}
            )
            for row in rows:
                key = row.event_time.replace(second=0, microsecond=0).isoformat()
                bucket = buckets[key]
                bucket["count"] += 1
                bucket["by_source"][row.source] += 1
                bucket["by_route"][row.decision_route or "unknown"] += 1
            result = {
                "ip": address,
                "window_minutes": window_minutes,
                "start": start,
                "end": end,
                "truncated": len(rows) == MAX_TIMELINE_ROWS,
                "total": len(rows),
                "buckets": [
                    {
                        "minute": minute,
                        "count": value["count"],
                        "by_source": dict(value["by_source"]),
                        "by_route": dict(value["by_route"]),
                    }
                    for minute, value in sorted(buckets.items())
                ],
            }
        except ToolRejected as exc:
            self._audit("get_timeline", params, f"rejected:{exc.code}")
            raise
        self._audit("get_timeline", params, "ok", {"total": result["total"]})
        return result

    # -- evidence -----------------------------------------------------------

    def _resolve_evidence(self, event: SecurityEvent) -> Path | None:
        raw_file = (event.raw_data or {}).get("raw_file")
        if event.raw_ref:
            text = event.raw_ref.split("#L", 1)[0]
            candidate = Path(text)
            if not candidate.is_absolute():
                candidate = self.data_root / candidate
            return candidate
        if event.detection_task_id and raw_file:
            task = self.db.get(DetectionTask, event.detection_task_id)
            if task is not None:
                return self.data_root / task.raw_output_path / str(raw_file)
        return None

    def _path_allowed(self, path: Path) -> bool:
        try:
            resolved = path.resolve()
        except OSError:
            return False
        return any(
            resolved == root or root in resolved.parents for root in self.allowed_roots
        )

    def get_evidence(self, event_id: str) -> dict[str, Any]:
        """Return the raw engine record line(s) backing one event, bounded and redacted."""
        params = {"event_id": event_id}
        try:
            key = self._identifier(event_id, "event_id")
            event = self.db.scalar(
                select(SecurityEvent).where(SecurityEvent.event_id == key)
            )
            if event is None:
                raise ToolRejected("event_not_found", f"event {key!r} does not exist")
            path = self._resolve_evidence(event)
            if path is None:
                raise ToolRejected("evidence_unavailable", "no raw_ref for this event")
            if not self._path_allowed(path):
                raise ToolRejected(
                    "evidence_out_of_scope",
                    "evidence path is outside the allowed data/log roots",
                )
            if not path.is_file():
                raise ToolRejected("evidence_unavailable", "evidence file does not exist")

            index = (event.raw_data or {}).get("raw_record_index")
            lines = self._read_lines(path, index)
            if not lines:
                raise ToolRejected("evidence_unavailable", "no matching record line")
            result = {
                "event_id": event.event_id,
                "raw_ref": event.raw_ref,
                "path": str(path),
                "line_index": index,
                "lines": lines,
            }
        except ToolRejected as exc:
            self._audit("get_evidence", params, f"rejected:{exc.code}")
            raise
        except OSError as exc:
            self._audit("get_evidence", params, f"rejected:evidence_unavailable", str(exc))
            raise ToolRejected("evidence_unavailable", "evidence could not be read") from exc
        self._audit("get_evidence", params, "ok")
        return result

    def _read_lines(self, path: Path, index: Any) -> list[str]:
        budget = MAX_EVIDENCE_BYTES
        wanted = None
        if isinstance(index, int) and not isinstance(index, bool) and index >= 0:
            wanted = index
        collected: list[str] = []
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_number, line in enumerate(handle):
                if wanted is None:
                    if sum(len(item) for item in collected) + len(line) > budget:
                        break
                    collected.append(line.rstrip("\n"))
                elif wanted - MAX_EVIDENCE_CONTEXT <= line_number <= wanted + MAX_EVIDENCE_CONTEXT:
                    if sum(len(item) for item in collected) + len(line) > budget:
                        break
                    collected.append(line.rstrip("\n"))
                if len(collected) >= 2 * MAX_EVIDENCE_CONTEXT + 1:
                    break
        return collected
