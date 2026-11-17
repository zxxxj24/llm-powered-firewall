from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter
from sqlalchemy import func, select

from backend.api.deps import DbSession
from backend.models.security_event import SecurityEvent
from backend.schemas.event import EventRead
from backend.schemas.stats import OverviewStats

router = APIRouter(prefix="/stats", tags=["stats"])


@router.get("/overview", response_model=OverviewStats, summary="Platform statistics from the database")
def overview(db: DbSession) -> OverviewStats:
    label_rows = db.execute(
        select(SecurityEvent.label, func.count()).group_by(SecurityEvent.label)
    ).all()
    label_counts = {label: count for label, count in label_rows}

    severity_rows = db.execute(
        select(SecurityEvent.severity, func.count()).group_by(SecurityEvent.severity)
    ).all()
    severity_map = {severity: count for severity, count in severity_rows}
    by_severity = {str(value): int(severity_map.get(value, 0)) for value in range(11)}

    type_rows = db.execute(
        select(SecurityEvent.event_type, func.count())
        .group_by(SecurityEvent.event_type)
        .order_by(func.count().desc())
    ).all()
    by_event_type = {str(event_type): int(count) for event_type, count in type_rows}

    source_rows = db.execute(
        select(SecurityEvent.source, func.count()).group_by(SecurityEvent.source)
    ).all()
    by_source = {str(source): int(count) for source, count in source_rows}

    recent = db.scalars(
        select(SecurityEvent)
        .order_by(SecurityEvent.event_time.desc(), SecurityEvent.created_at.desc())
        .limit(5)
    ).all()

    normal = int(label_counts.get("normal", 0))
    attack = int(label_counts.get("attack", 0))
    unknown = int(label_counts.get("unknown", 0))
    total = normal + attack + unknown

    return OverviewStats(
        total_events=total,
        normal_events=normal,
        attack_events=attack,
        unknown_events=unknown,
        by_severity=by_severity,
        by_event_type=by_event_type,
        by_source=by_source,
        recent_events=[EventRead.model_validate(row) for row in recent],
        generated_at=datetime.now(timezone.utc),
    )
