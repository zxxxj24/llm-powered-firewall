"""Authorize temporary HTTP controls from verified service observations."""

import argparse
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.db.session import SessionLocal
from backend.models.service_control import DirectoryPublication, ServiceControl, ServiceObservation
from backend.policy import web_alerts
from backend.schemas.service_controls import (
    ControlRecovery, HandledObservation, PublishedDirectory, RateLimitHit, ServiceControlRead,
)
from backend.schemas.web_evidence import ApprovalEvidence

WINDOW = timedelta(seconds=10)
THRESHOLD = 6
MIN_SUCCESS_SPAN = timedelta(seconds=5)
ROUTE_BASELINE_WINDOW = timedelta(minutes=14)
ROUTE_BASELINE_ROW_BUDGET = 5000
MIN_BASELINE_PEERS = 3
OPEN_STATES = ("approved", "active")

ROUTE_SUCCESS_BASELINE = text("""
    WITH sampled AS MATERIALIZED (
        SELECT session_id, handled_at
        FROM service_observations
        WHERE service_id = :service_id AND route_group = :route_group
          AND session_id IS NOT NULL AND session_id <> :session_id
          AND permission_decision IS NULL AND NOT profile_only
          AND automation_kind IS NULL
          AND status_code BETWEEN 200 AND 299
          AND handled_at > :history_start AND handled_at <= :history_end
        ORDER BY handled_at DESC, observation_id
        LIMIT :scan_limit
    ), per_session AS (
        SELECT session_id, count(*) AS requests
        FROM sampled
        GROUP BY session_id, date_bin('10 seconds', handled_at, TIMESTAMPTZ '2000-01-01')
    )
    SELECT count(DISTINCT session_id) AS peer_count,
           coalesce(percentile_disc(0.95) WITHIN GROUP (ORDER BY requests), 0) AS p95
    FROM per_session
""")


def record_directory_publication(db: Session, service_id: str, publication: PublishedDirectory) -> None:
    now = datetime.now(timezone.utc)
    if not now - web_alerts.CONTEXT_WINDOW < publication.served_at <= now:
        return
    with db.begin():
        db.execute(
            insert(DirectoryPublication)
            .values(service_id=service_id, **publication.model_dump())
            .on_conflict_do_nothing(index_elements=[DirectoryPublication.service_id, DirectoryPublication.request_id])
        )


def session_resource_units(
    db: Session, service_id: str, session_id: UUID, cutoff: datetime, now: datetime,
) -> int:
    total = db.scalar(
        select(func.coalesce(func.sum(ServiceObservation.resource_units), 0)).where(
            ServiceObservation.service_id == service_id,
            ServiceObservation.session_id == session_id,
            ServiceObservation.permission_decision.is_(None),
            ServiceObservation.profile_only.is_(False),
            ServiceObservation.status_code.between(200, 299),
            ServiceObservation.handled_at > cutoff,
            ServiceObservation.handled_at <= now,
        )
    )
    return int(total or 0)


def record_handled_request(
    db: Session, service_id: str, observation: HandledObservation, ttl_seconds: int,
    *, review_mode: str = "off", deterministic_limits: bool = True,
    session_resource_budget: int = 0,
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
        if inserted is None or observation.profile_only:
            return None
        web_alerts.enqueue(db, service_id, observation, now, review_mode)
        session_id = observation.session_id
        if (
            not deterministic_limits or session_id is None or observation.permission_decision is not None
            or observation.automation_kind is not None or not 200 <= observation.status_code <= 299
        ):
            return None
        blocked_reason, cutoff = authorization_window(
            db, service_id, session_id, now, observation.handled_at, cutoff
        )
        if blocked_reason:
            return None
        if observation.handled_at <= cutoff:
            return None

        request_ids = recent_success_request_ids(db, service_id, session_id, cutoff, now,
                                                 route_group=observation.route_group)
        count = len(request_ids)
        if count != THRESHOLD:
            return None
        resource_budget_breached = (
            session_resource_budget > 0
            and session_resource_units(db, service_id, session_id, cutoff, now) >= session_resource_budget
        )
        if observation.route_group is not None and not resource_budget_breached:
            peers, p95 = route_success_baseline(
                db, service_id, observation.route_group, session_id, now,
            )
            if peers >= MIN_BASELINE_PEERS and p95 >= THRESHOLD and count <= p95:
                return None

        return approve(
            db, service_id=service_id, session_id=session_id, observation_id=observation.observation_id,
            count=count, now=now, ttl_seconds=ttl_seconds,
            approval_evidence=ApprovalEvidence(
                method="recent_session_successes", window_start=cutoff, evidence_request_ids=request_ids,
                checks=[
                    "trusted_session", "fresh_window", "no_existing_control", "success_threshold",
                    "session_resource_budget" if resource_budget_breached else "sustained_route_window",
                ],
            ),
        )


def recent_success_request_ids(
    db: Session, service_id: str, session_id: UUID, cutoff: datetime, now: datetime,
    *, route_group: str | None = None, visible_at: datetime | None = None,
) -> list[UUID]:
    evidence = select(ServiceObservation.request_id, func.max(ServiceObservation.handled_at).label("handled_at")).where(
        ServiceObservation.service_id == service_id,
        ServiceObservation.session_id == session_id,
        ServiceObservation.route_group == route_group,
        ServiceObservation.permission_decision.is_(None),
        ServiceObservation.profile_only.is_(False),
        ServiceObservation.status_code.between(200, 299),
        ServiceObservation.handled_at > cutoff,
        ServiceObservation.handled_at <= now,
    )
    if visible_at is not None:
        evidence = evidence.where(ServiceObservation.ingested_at <= visible_at)
    distinct = evidence.group_by(ServiceObservation.request_id).subquery()
    newest = (distinct.c.handled_at.desc(), distinct.c.request_id.desc())
    oldest = (distinct.c.handled_at, distinct.c.request_id)
    ranked = select(distinct, func.row_number().over(order_by=newest).label("newest"),
                    func.row_number().over(order_by=oldest).label("oldest")).subquery()
    rows = list(db.execute(select(ranked.c.request_id, ranked.c.handled_at)
                           .where(or_(ranked.c.newest < THRESHOLD, ranked.c.oldest == 1))
                           .order_by(ranked.c.newest)))
    if len(rows) < THRESHOLD or rows[0].handled_at - rows[-1].handled_at < MIN_SUCCESS_SPAN:
        return []
    return [row.request_id for row in rows]


def route_success_baseline(
    db: Session, service_id: str, route_group: str, session_id: UUID, now: datetime,
) -> tuple[int, int]:
    """Return (peer sessions, p95 successes per 10s) excluding the live window."""
    history_end = now - WINDOW
    row = db.execute(ROUTE_SUCCESS_BASELINE, {
        "service_id": service_id, "route_group": route_group, "session_id": session_id,
        "history_start": history_end - ROUTE_BASELINE_WINDOW, "history_end": history_end,
        "scan_limit": ROUTE_BASELINE_ROW_BUDGET,
    }).mappings().one()
    return int(row["peer_count"]), int(row["p95"])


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
    approval_evidence: ApprovalEvidence | None = None,
) -> ServiceControl:
    control = ServiceControl(
        service_id=service_id, session_id=session_id, evidence_observation_id=observation_id,
        evidence_count=count, state="approved", approved_at=now,
        expires_at=now + timedelta(seconds=ttl_seconds), review_id=review_id,
        approval_evidence=approval_evidence.model_dump(mode="json") if approval_evidence is not None else None,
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
    parser.add_argument("action", choices=("show", "revoke", "verify-peer"))
    parser.add_argument("control_id", type=UUID)
    parser.add_argument("peer_request_id", type=UUID, nargs="?")
    args = parser.parse_args()
    if (args.action == "verify-peer") != (args.peer_request_id is not None):
        parser.error("verify-peer requires one comparison request ID")
    settings = get_settings()
    with SessionLocal() as db:
        if args.action == "revoke":
            control = revoke(db, settings.service_control_service_id, args.control_id)
        elif args.action == "verify-peer":
            from backend.policy.web_evidence import register_comparison

            try:
                control = register_comparison(db, settings.service_control_service_id, args.control_id, args.peer_request_id)
            except ValueError as error:
                parser.exit(1, f"{error}\n")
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
