from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter
from sqlalchemy import func, select

from backend.api.deps import DbSession
from backend.models.security_event import SecurityEvent
from backend.policy.event_triage import read_events
from backend.schemas.stats import OverviewStats, ThreatActivity, ThreatBucket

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
        recent_events=read_events(db, recent),
        generated_at=datetime.now(timezone.utc),
    )


@router.get("/threat-activity", response_model=ThreatActivity)
def threat_activity(db: DbSession, window: Literal["24h", "7d", "30d"] = "24h") -> ThreatActivity:
    now = datetime.now(timezone.utc)
    hour = now.replace(minute=0, second=0, microsecond=0)
    if window == "24h":
        unit, length, last, step = "hour", 24, hour, timedelta(hours=1)
    else:
        unit, length, last, step = "day", int(window[:-1]), hour.replace(hour=0), timedelta(days=1)
    start = last - (length - 1) * step
    scope = (SecurityEvent.event_time >= start, SecurityEvent.event_time <= now)
    attack = SecurityEvent.label == "attack"
    behavioral = (SecurityEvent.label == "unknown") & (SecurityEvent.event_type == "behavior_anomaly")
    rejected = (SecurityEvent.source == "coraza") & (SecurityEvent.event_type == "waf_rejection")
    bucket = func.date_trunc(unit, SecurityEvent.event_time, "UTC").label("bucket")
    rows = db.execute(select(
        bucket, func.count().filter(attack), func.count().filter(behavioral), func.count().filter(rejected),
    ).where(*scope, attack | behavioral | rejected).group_by(bucket))
    counts = {time: (attacks, alerts, rejections) for time, attacks, alerts, rejections in rows}
    type_rows = db.execute(select(SecurityEvent.attack_type, func.count()).where(
        *scope, attack,
    ).group_by(SecurityEvent.attack_type).order_by(func.count().desc(), SecurityEvent.attack_type))
    source_rows = db.execute(select(SecurityEvent.source, func.count()).where(
        *scope, attack,
    ).group_by(SecurityEvent.source).order_by(func.count().desc(), SecurityEvent.source))
    severity_rows = db.execute(select(
        SecurityEvent.severity, func.count(),
    ).where(*scope).group_by(SecurityEvent.severity)).all()
    severity_map = {severity: count for severity, count in severity_rows}
    by_severity = {str(value): int(severity_map.get(value, 0)) for value in range(11)}
    total, high_severity = db.execute(select(
        func.count(), func.count().filter(attack, SecurityEvent.severity >= 8),
    ).where(*scope)).one()
    buckets = []
    for index in range(length):
        timestamp = start + index * step
        attacks, alerts, rejections = counts.get(timestamp, (0, 0, 0))
        buckets.append(ThreatBucket(starts_at=timestamp, ends_at=min(timestamp + step, now),
                                    attacks=attacks, behavioral_alerts=alerts, waf_rejections=rejections))
    return ThreatActivity(window=window, starts_at=start, generated_at=now, buckets=buckets,
                          attack_types={key or "_unclassified": value for key, value in type_rows},
                          attack_sources=dict(source_rows.tuples().all()), by_severity=by_severity,
                          total_events=total, high_severity_attacks=high_severity)
