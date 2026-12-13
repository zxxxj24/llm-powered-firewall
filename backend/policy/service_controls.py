"""Authorize temporary HTTP controls from verified service observations."""

import argparse
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.db.session import SessionLocal
from backend.models.service_control import ServiceControl, ServiceObservation
from backend.policy import web_alerts
from backend.schemas.service_controls import ControlRecovery, HandledObservation, RateLimitHit, ServiceControlRead

WINDOW = timedelta(seconds=10)
THRESHOLD = 6
OPEN_STATES = ("approved", "active")


def record_handled_request(
    db: Session, service_id: str, observation: HandledObservation, ttl_seconds: int,
    *, review_mode: str = "off", deterministic_limits: bool = True,
) -> ServiceControl | None:
    with db.begin():
        # Serialize approvals for this service and subject across policy centre processes.
        lock_subject(db, service_id, observation.session_id)
        now = datetime.now(timezone.utc)
        cutoff = now - WINDOW
        if not cutoff < observation.handled_at <= now:
            return None

        inserted = db.scalar(
            insert(ServiceObservation)
            .values(service_id=service_id, **observation.model_dump())
            .on_conflict_do_nothing(index_elements=[ServiceObservation.observation_id])
            .returning(ServiceObservation.observation_id)
        )
        if inserted is None:
            return None
        web_alerts.enqueue(db, service_id, observation, now, review_mode)
        session_id = observation.session_id
        if not deterministic_limits or session_id is None or not 200 <= observation.status_code <= 299:
            return None
        blocked_reason, cutoff = authorization_window(
            db, service_id, session_id, now, observation.handled_at, cutoff
        )
        if blocked_reason:
            return None
        if observation.handled_at <= cutoff:
            return None

        evidence = (
            select(ServiceObservation.observation_id)
            .where(
                ServiceObservation.service_id == service_id,
                ServiceObservation.session_id == observation.session_id,
                ServiceObservation.status_code.between(200, 299),
                ServiceObservation.handled_at > cutoff,
                ServiceObservation.handled_at <= now,
            )
            .limit(THRESHOLD)
        )
        count = db.scalar(select(func.count()).select_from(evidence.subquery()))
        if count != THRESHOLD:
            return None

        return approve(
            db, service_id=service_id, session_id=session_id, observation_id=observation.observation_id,
            count=count, now=now, ttl_seconds=ttl_seconds,
        )


def lock_subject(db: Session, service_id: str, session_id: UUID | None) -> None:
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:subject, 0))"),
        {"subject": f"{service_id}:{session_id}"},
    )


def authorization_window(
    db: Session, service_id: str, session_id: UUID, now: datetime, anchor_at: datetime,
    cutoff: datetime,
) -> tuple[str | None, datetime]:
    previous = db.scalar(
        select(ServiceControl)
        .where(ServiceControl.service_id == service_id, ServiceControl.session_id == session_id)
        .order_by(ServiceControl.approved_at.desc())
        .limit(1)
        .with_for_update()
    )
    if previous is not None:
        if previous.state in OPEN_STATES:
            if previous.expires_at > now:
                return "existing_control", cutoff
            previous.state = "expired"
            db.flush()
        cutoff = max(cutoff, previous.revoked_at or previous.expires_at)
    if anchor_at <= cutoff:
        return "stale_evidence", cutoff
    return None, cutoff


def approve(
    db: Session, *, service_id: str, session_id: UUID, observation_id: UUID,
    count: int, now: datetime, ttl_seconds: int, review_id: UUID | None = None,
) -> ServiceControl:
    control = ServiceControl(
        service_id=service_id, session_id=session_id, evidence_observation_id=observation_id,
        evidence_count=count, state="approved", approved_at=now,
        expires_at=now + timedelta(seconds=ttl_seconds), review_id=review_id,
    )
    db.add(control)
    return control


def record_limited(db: Session, service_id: str, control_id: UUID, hit: RateLimitHit) -> None:
    now = datetime.now(timezone.utc)
    if not now - WINDOW < hit.enforced_at <= now:
        return
    with db.begin():
        db.execute(
            update(ServiceControl)
            .where(
                ServiceControl.control_id == control_id,
                ServiceControl.service_id == service_id,
                ServiceControl.session_id == hit.session_id,
                ServiceControl.approved_at <= hit.enforced_at,
                ServiceControl.expires_at > hit.enforced_at,
                or_(ServiceControl.revoked_at.is_(None), ServiceControl.revoked_at > hit.enforced_at),
                or_(
                    ServiceControl.first_limited_at.is_(None),
                    ServiceControl.first_limited_at > hit.enforced_at,
                ),
            )
            .values(first_limited_at=hit.enforced_at, first_limited_request_id=hit.request_id)
        )


def record_restored(db: Session, service_id: str, control_id: UUID, recovery: ControlRecovery) -> None:
    now = datetime.now(timezone.utc)
    if not now - WINDOW < recovery.handled_at <= now:
        return
    with db.begin():
        db.execute(
            update(ServiceControl)
            .where(
                ServiceControl.control_id == control_id,
                ServiceControl.service_id == service_id,
                ServiceControl.session_id == recovery.session_id,
                ServiceControl.state.in_(("expired", "revoked")),
                ServiceControl.first_limited_at.is_not(None),
                func.coalesce(ServiceControl.revoked_at, ServiceControl.expires_at) <= recovery.handled_at,
                or_(
                    ServiceControl.restored_at.is_(None),
                    ServiceControl.restored_at > recovery.handled_at,
                ),
            )
            .values(restored_at=recovery.handled_at, restored_request_id=recovery.request_id)
        )


def snapshot(db: Session, service_id: str) -> list[ServiceControl]:
    now = datetime.now(timezone.utc)
    with db.begin():
        db.execute(
            update(ServiceControl)
            .where(
                ServiceControl.service_id == service_id,
                ServiceControl.state.in_(OPEN_STATES),
                ServiceControl.expires_at <= now,
            )
            .values(state="expired")
        )
        return list(db.scalars(
            select(ServiceControl).where(
                ServiceControl.service_id == service_id,
                ServiceControl.state.in_(OPEN_STATES),
                ServiceControl.expires_at > now,
            )
        ))


def acknowledge_loaded(db: Session, service_id: str, control_id: UUID) -> None:
    now = datetime.now(timezone.utc)
    with db.begin():
        db.execute(
            update(ServiceControl)
            .where(
                ServiceControl.control_id == control_id,
                ServiceControl.service_id == service_id,
                ServiceControl.state == "approved",
                ServiceControl.expires_at > now,
            )
            .values(state="active", loaded_at=now)
        )


def revoke(db: Session, service_id: str, control_id: UUID) -> ServiceControl | None:
    now = datetime.now(timezone.utc)
    with db.begin():
        return db.scalar(
            update(ServiceControl)
            .where(
                ServiceControl.control_id == control_id,
                ServiceControl.service_id == service_id,
                ServiceControl.state.in_(OPEN_STATES),
                ServiceControl.expires_at > now,
            )
            .values(state="revoked", revoked_at=now)
            .returning(ServiceControl)
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect or revoke a service control")
    parser.add_argument("action", choices=("show", "revoke"))
    parser.add_argument("control_id", type=UUID)
    args = parser.parse_args()
    settings = get_settings()
    with SessionLocal() as db:
        if args.action == "revoke":
            control = revoke(db, settings.service_control_service_id, args.control_id)
        else:
            control = db.scalar(select(ServiceControl).where(
                ServiceControl.control_id == args.control_id,
                ServiceControl.service_id == settings.service_control_service_id,
            ))
        if control is None:
            parser.exit(1, "No matching service control for this operation\n")
        print(ServiceControlRead.model_validate(control).model_dump_json())


if __name__ == "__main__":
    main()
