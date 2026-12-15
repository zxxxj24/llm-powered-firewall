"""Bounded Web review exceptions and operator feedback helpers."""

from __future__ import annotations

from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models.analysis import AnalysisRequest
from backend.models.service_control import ServiceObservation
from backend.models.web_governance import WebException, WebReviewFeedback
from backend.schemas.web_governance import ReviewFeedbackCreate

EVENT_SIGNALS = (
    ("web:permission-denial:", "repeated_permission_denial"),
    ("web:repeated-not-found:", "repeated_not_found"),
    ("web:repeated-target:", "repeated_target"),
    ("web:route-deviation:", "route_session_deviation"),
)


def signal_for_event(event_id: str) -> str | None:
    return next((signal for prefix, signal in EVENT_SIGNALS if event_id.startswith(prefix)), None)


def matching_exception(
    db: Session, service_id: str, signal: str, observations: list[ServiceObservation], now: datetime,
) -> WebException | None:
    if not observations:
        return None
    rows = db.scalars(
        select(WebException)
        .where(
            WebException.service_id == service_id,
            WebException.signal == signal,
            WebException.expires_at > now,
            WebException.revoked_at.is_(None),
        )
        .order_by(WebException.created_at.desc(), WebException.exception_id.desc())
        .limit(100)
    )
    for exception in rows:
        if not all(row.route_group == exception.route_group for row in observations):
            continue
        if exception.automation_kind is not None and not all(
            row.automation_kind == exception.automation_kind for row in observations
        ):
            continue
        if exception.referrer_kind is not None and not all(
            row.referrer_kind == exception.referrer_kind for row in observations
        ):
            continue
        return exception
    return None


def create_exception(
    db: Session, *, service_id: str, signal: str, anchor: ServiceObservation, reason: str,
    created_by: str, ttl_seconds: int, source_analysis_id: UUID | None, now: datetime,
) -> WebException:
    if anchor.route_group is None:
        raise ValueError("An exception requires a trusted route group")
    exception = WebException(
        service_id=service_id, signal=signal, route_group=anchor.route_group,
        automation_kind=anchor.automation_kind, referrer_kind=anchor.referrer_kind,
        reason=reason, created_by=created_by, source_analysis_id=source_analysis_id,
        created_at=now, expires_at=now + timedelta(seconds=ttl_seconds),
    )
    db.add(exception)
    return exception


def add_feedback(
    db: Session, job: AnalysisRequest, anchor: ServiceObservation, feedback: ReviewFeedbackCreate,
    *, service_id: str, exception: WebException | None, now: datetime, operator: str,
) -> WebReviewFeedback:
    row = WebReviewFeedback(
        analysis_id=job.analysis_id, service_id=service_id, disposition=feedback.disposition,
        reason=feedback.reason, operator=operator, exception_id=exception.exception_id if exception else None,
        created_at=now,
    )
    db.add(row)
    return row


def active_exceptions(db: Session, service_id: str, now: datetime) -> list[WebException]:
    return list(db.scalars(
        select(WebException)
        .where(
            WebException.service_id == service_id,
            WebException.expires_at > now,
            WebException.revoked_at.is_(None),
        )
        .order_by(WebException.expires_at, WebException.exception_id)
    ))


def revoke_exception(db: Session, service_id: str, exception_id, now: datetime) -> WebException | None:
    exception = db.scalar(
        select(WebException)
        .where(
            WebException.exception_id == exception_id,
            WebException.service_id == service_id,
            WebException.revoked_at.is_(None),
        )
        .with_for_update()
    )
    if exception is None:
        return None
    exception.revoked_at = now
    return exception
