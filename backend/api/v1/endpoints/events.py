from __future__ import annotations

import math
from datetime import datetime
from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from sqlalchemy import func, select

from backend.api.deps import DbSession
from backend.core.config import get_settings
from backend.core.exceptions import AppError
from backend.models.detection_task import DetectionTask
from backend.models.security_event import SecurityEvent
from backend.policy.event_triage import investigate_event, read_events
from backend.schemas.event import (
    EventEvidenceResponse,
    EventInvestigation,
    EventLabel,
    EventListResponse,
    EventRead,
)

router = APIRouter(prefix="/events", tags=["events"])


@router.get("", response_model=EventListResponse, summary="List security events")
def list_events(
    request: Request,
    db: DbSession,
    page: int = Query(default=1, ge=1, description="1-based page number"),
    page_size: int = Query(default=20, ge=1, le=100, description="Items per page (max 100)"),
    label: EventLabel | None = Query(default=None, description="normal / attack / unknown"),
    event_type: str | None = Query(default=None, max_length=64),
    source: str | None = Query(default=None, max_length=64),
    src_ip: str | None = Query(default=None, max_length=45),
    src_port: int | None = Query(default=None, ge=0, le=65535),
    dst_ip: str | None = Query(default=None, max_length=45),
    dst_port: int | None = Query(default=None, ge=0, le=65535),
    protocol: str | None = Query(default=None, max_length=32),
    flow_id: str | None = Query(default=None, max_length=64, description="Legacy generic field"),
    suricata_flow_id: str | None = Query(default=None, max_length=64),
    zeek_uid: str | None = Query(default=None, max_length=64),
    coraza_transaction_id: str | None = Query(default=None, max_length=64),
    collector: str | None = Query(default=None, max_length=32),
    decision_route: str | None = Query(default=None, max_length=16),
    analysis_status: str | None = Query(default=None, max_length=16),
    attack_type: str | None = Query(default=None, max_length=64),
    detection_task_id: UUID | None = Query(default=None, description="Filter by detection task"),
    severity_min: int | None = Query(default=None, ge=0, le=10),
    severity_max: int | None = Query(default=None, ge=0, le=10),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    end_time_exclusive: bool = Query(default=False),
) -> EventListResponse:
    allowed = {
        "page",
        "page_size",
        "label",
        "event_type",
        "source",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "protocol",
        "flow_id",
        "suricata_flow_id",
        "zeek_uid",
        "coraza_transaction_id",
        "collector",
        "decision_route",
        "analysis_status",
        "attack_type",
        "detection_task_id",
        "severity_min",
        "severity_max",
        "start_time",
        "end_time",
        "end_time_exclusive",
    }
    unknown = sorted(set(request.query_params.keys()) - allowed)
    if unknown:
        raise AppError(
            f"Unsupported query parameter(s): {', '.join(unknown)}",
            code="unsupported_query_parameter",
            status_code=422,
        )
    if severity_min is not None and severity_max is not None and severity_min > severity_max:
        raise AppError("severity_min must be <= severity_max", code="invalid_range")
    if start_time is not None and end_time is not None and start_time > end_time:
        raise AppError("start_time must be <= end_time", code="invalid_range")

    filters = []
    if label is not None:
        filters.append(SecurityEvent.label == label)
    if event_type:
        filters.append(SecurityEvent.event_type == event_type)
    if source:
        filters.append(SecurityEvent.source == source)
    if src_ip:
        filters.append(SecurityEvent.src_ip == src_ip)
    if src_port is not None:
        filters.append(SecurityEvent.src_port == src_port)
    if dst_ip:
        filters.append(SecurityEvent.dst_ip == dst_ip)
    if dst_port is not None:
        filters.append(SecurityEvent.dst_port == dst_port)
    if protocol:
        filters.append(SecurityEvent.protocol == protocol.upper())
    if flow_id:
        filters.append(SecurityEvent.flow_id == flow_id)
    if suricata_flow_id:
        filters.append(SecurityEvent.suricata_flow_id == suricata_flow_id)
    if zeek_uid:
        filters.append(SecurityEvent.zeek_uid == zeek_uid)
    if coraza_transaction_id:
        filters.append(SecurityEvent.coraza_transaction_id == coraza_transaction_id)
    if collector:
        filters.append(SecurityEvent.collector == collector)
    if decision_route:
        filters.append(SecurityEvent.decision_route == decision_route)
    if analysis_status:
        filters.append(SecurityEvent.analysis_status == analysis_status)
    if attack_type == "_unclassified":
        filters.extend([SecurityEvent.label == "attack", SecurityEvent.attack_type.is_(None)])
    elif attack_type:
        filters.append(SecurityEvent.attack_type == attack_type)
    if detection_task_id is not None:
        filters.append(SecurityEvent.detection_task_id == detection_task_id)
    if severity_min is not None:
        filters.append(SecurityEvent.severity >= severity_min)
    if severity_max is not None:
        filters.append(SecurityEvent.severity <= severity_max)
    if start_time is not None:
        filters.append(SecurityEvent.event_time >= start_time)
    if end_time is not None:
        filters.append(SecurityEvent.event_time < end_time if end_time_exclusive else SecurityEvent.event_time <= end_time)

    total = db.scalar(select(func.count()).select_from(SecurityEvent).where(*filters)) or 0
    rows = db.scalars(
        select(SecurityEvent)
        .where(*filters)
        .order_by(SecurityEvent.event_time.desc(), SecurityEvent.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return EventListResponse(
        items=read_events(db, rows),
        total=total,
        page=page,
        page_size=page_size,
        pages=math.ceil(total / page_size) if total else 0,
    )


@router.get("/{event_id}", response_model=EventRead, summary="Get one security event")
def get_event(event_id: str, db: DbSession) -> EventRead:
    row = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id))
    if row is None:
        raise AppError("Security event not found", status_code=404, code="event_not_found")
    return read_events(db, [row])[0]


@router.get("/{event_id}/investigation", response_model=EventInvestigation)
def event_investigation(event_id: str, db: DbSession, response: Response) -> EventInvestigation:
    row = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id))
    if row is None:
        raise AppError("Security event not found", status_code=404, code="event_not_found")
    response.headers["Cache-Control"] = "no-store"
    return investigate_event(db, row, get_settings().service_control_service_id)


def _allowed_evidence_path(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    roots = [Path(get_settings().data_root).resolve(), Path("/var/log").resolve()]
    return any(resolved == root or root in resolved.parents for root in roots)


def _evidence_path(db, event: SecurityEvent) -> Path | None:
    raw_file = (event.raw_data or {}).get("raw_file")
    if event.raw_ref:
        text = event.raw_ref.split("#L", 1)[0]
        candidate = Path(text)
        if not candidate.is_absolute():
            candidate = Path(get_settings().data_root) / candidate
        return candidate
    if event.detection_task_id and raw_file:
        task = db.get(DetectionTask, event.detection_task_id)
        if task is not None:
            return Path(get_settings().data_root) / task.raw_output_path / str(raw_file)
    return None


@router.get(
    "/{event_id}/evidence",
    response_model=EventEvidenceResponse,
    summary="Locate the raw engine record for one event",
)
def get_event_evidence(event_id: str, db: DbSession) -> EventEvidenceResponse:
    event = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id))
    if event is None:
        raise AppError("Security event not found", status_code=404, code="event_not_found")

    raw_file = (event.raw_data or {}).get("raw_file")
    raw_index = (event.raw_data or {}).get("raw_record_index")
    path = _evidence_path(db, event)
    base = EventEvidenceResponse(
        event_id=event.event_id,
        available=False,
        raw_ref=event.raw_ref,
        raw_file=str(raw_file) if raw_file else None,
        raw_record_index=int(raw_index) if raw_index is not None else None,
        detection_task_id=event.detection_task_id,
    )
    if path is None:
        base.reason = "no raw_ref or detection task raw file"
        return base
    if not _allowed_evidence_path(path):
        base.reason = "raw path is outside allowed evidence roots"
        return base
    if not path.is_file():
        base.reason = "raw file not found"
        return base

    line_number = None
    if raw_index is not None:
        line_number = int(raw_index) + 1
    elif "#L" in (event.raw_ref or ""):
        try:
            line_number = int(event.raw_ref.rsplit("#L", 1)[1])
        except ValueError:
            line_number = None
    if line_number is None:
        base.available = True
        base.reason = "raw file exists but line index is unavailable"
        return base
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for current, line in enumerate(handle, start=1):
                if current == line_number:
                    base.available = True
                    base.content = line[:4096]
                    return base
    except OSError as exc:
        base.reason = f"raw file read failed: {type(exc).__name__}"
        return base
    base.reason = f"line {line_number} not found in raw file"
    return base
