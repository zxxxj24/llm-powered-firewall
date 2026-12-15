from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from backend.api.deps import DbSession
from backend.core.config import get_settings
from backend.core.exceptions import AppError
from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.models.service_control import ServiceControl, ServiceObservation
from backend.models.web_governance import WebException, WebReviewFeedback
from backend.policy.web_alerts import directory_alert_id
from backend.policy.web_evidence import outcome
from backend.policy.web_governance import add_feedback, create_exception, signal_for_event
from backend.schemas.analysis import AnalysisRequestListResponse, AnalysisRequestRead
from backend.schemas.web_governance import ReviewFeedbackCreate, ReviewFeedbackRead
from backend.schemas.web_review import CONTRACT

router = APIRouter(prefix="/analysis", tags=["analysis"])


@router.get(
    "/requests",
    response_model=AnalysisRequestListResponse,
    summary="List low-confidence events queued for LLM review",
)
def list_analysis_requests(
    db: DbSession,
    status: str | None = Query(default=None, max_length=16),
    contract_version: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> AnalysisRequestListResponse:
    filters = []
    if status:
        filters.append(AnalysisRequest.status == status)
    if contract_version:
        filters.append(AnalysisRequest.contract_version == contract_version)
    total = db.scalar(select(func.count()).select_from(AnalysisRequest).where(*filters)) or 0
    rows = db.scalars(
        select(AnalysisRequest)
        .where(*filters)
        .order_by(AnalysisRequest.created_at.desc(), AnalysisRequest.analysis_id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return AnalysisRequestListResponse(
        items=[AnalysisRequestRead.model_validate(row) for row in rows],
        total=int(total),
    )


@router.post(
    "/requests/{analysis_id}/feedback",
    response_model=ReviewFeedbackRead,
    status_code=201,
    summary="Record operator feedback and optionally create a narrow temporary exception",
)
def submit_review_feedback(
    analysis_id: str, feedback: ReviewFeedbackCreate, db: DbSession,
) -> ReviewFeedbackRead:
    try:
        parsed = UUID(analysis_id)
    except ValueError as exc:
        raise AppError("Invalid analysis id", status_code=400, code="invalid_analysis_id") from exc
    now = datetime.now(timezone.utc)
    settings = get_settings()
    with db.begin():
        job = db.scalar(select(AnalysisRequest).where(
            AnalysisRequest.analysis_id == parsed,
        ).with_for_update())
        if job is None:
            raise AppError("Analysis request not found", status_code=404, code="analysis_not_found")
        if job.source != "web_service":
            raise AppError("Feedback is only supported for Web reviews", status_code=400,
                           code="unsupported_feedback_source")
        anchor = db.get(ServiceObservation, job.anchor_observation_id)
        if anchor is None:
            raise AppError("Review evidence is unavailable", status_code=404, code="review_evidence_not_found")
        if settings.service_control_service_id and anchor.service_id != settings.service_control_service_id:
            raise AppError("Review belongs to another service", status_code=403, code="review_service_mismatch")
        signal = signal_for_event(job.event_id)
        if signal is None:
            raise AppError("Review signal cannot be scoped", status_code=400, code="unsupported_feedback_signal")
        exception = None
        if feedback.disposition == "false_positive" and feedback.create_exception:
            ttl = feedback.ttl_seconds or settings.web_exception_ttl_seconds
            try:
                exception = create_exception(
                    db, service_id=anchor.service_id, signal=signal, anchor=anchor,
                    reason=feedback.reason, created_by=feedback.operator, ttl_seconds=ttl,
                    source_analysis_id=job.analysis_id, now=now,
                )
            except ValueError as exc:
                raise AppError(str(exc), status_code=400, code="exception_scope_unavailable") from exc
            db.flush()
        row = add_feedback(
            db, job, anchor, feedback, service_id=anchor.service_id, exception=exception,
            now=now, operator=feedback.operator,
        )
        db.flush()
        result = ReviewFeedbackRead(
            feedback_id=row.feedback_id, analysis_id=row.analysis_id, service_id=row.service_id,
            disposition=row.disposition, reason=row.reason, operator=row.operator,
            exception_id=row.exception_id,
            exception_expires_at=exception.expires_at if exception else None,
            created_at=row.created_at,
        )
    return result


@router.get(
    "/requests/{analysis_id}",
    response_model=AnalysisRequestRead,
    summary="Get one LLM review request",
)
def get_analysis_request(analysis_id: str, db: DbSession) -> AnalysisRequestRead:
    try:
        parsed = UUID(analysis_id)
    except ValueError as exc:
        raise AppError("Invalid analysis id", status_code=400, code="invalid_analysis_id") from exc
    row = db.get(AnalysisRequest, parsed)
    if row is None:
        raise AppError("Analysis request not found", status_code=404, code="analysis_not_found")
    detail = AnalysisRequestRead.model_validate(row)
    if row.contract_version == CONTRACT:
        anchor = db.get(ServiceObservation, row.anchor_observation_id)
        control = db.scalar(select(ServiceControl).where(ServiceControl.review_id == row.analysis_id))
        detail.anchor_request_id = anchor.request_id if anchor else None
        detail.route_group = anchor.route_group if anchor else None
        if row.failure_reason == "stale_directory_links" and anchor is not None:
            alert = db.scalar(select(SecurityEvent).where(
                SecurityEvent.event_id == directory_alert_id(anchor.observation_id),
            ))
            if alert is not None:
                detail.directory_alert_event_id = alert.event_id
                detail.directory_version = (alert.normalized_data or {}).get("directory_version")
        detail.actual_action = "unchanged"
        if control is not None:
            detail.control_id = control.control_id
            detail.control_state = control.state
            detail.approved_at = control.approved_at
            detail.loaded_at = control.loaded_at
            detail.first_limited_at = control.first_limited_at
            detail.expires_at = control.expires_at
            detail.revoked_at = control.revoked_at
            detail.restored_at = control.restored_at
            detail.restored_request_id = control.restored_request_id
            detail.first_limited_request_id = control.first_limited_request_id
            if outcome(db, control.service_id, control.first_limited_request_id, control.first_limited_at,
                       control.session_id, limited=True).state == "confirmed":
                detail.actual_action = "rate_limit"
            detail.recovery_verified = outcome(
                db, control.service_id, control.restored_request_id, control.restored_at,
                control.session_id, limited=False,
            ).state == "confirmed"
        latest_feedback = db.scalar(
            select(WebReviewFeedback)
            .where(WebReviewFeedback.analysis_id == row.analysis_id)
            .order_by(WebReviewFeedback.created_at.desc(), WebReviewFeedback.feedback_id.desc())
            .limit(1)
        )
        if latest_feedback is not None:
            exception = (
                db.get(WebException, latest_feedback.exception_id) if latest_feedback.exception_id else None
            )
            detail.feedback = ReviewFeedbackRead(
                feedback_id=latest_feedback.feedback_id, analysis_id=latest_feedback.analysis_id,
                service_id=latest_feedback.service_id, disposition=latest_feedback.disposition,
                reason=latest_feedback.reason, operator=latest_feedback.operator,
                exception_id=latest_feedback.exception_id,
                exception_expires_at=exception.expires_at if exception else None,
                created_at=latest_feedback.created_at,
            )
    return detail
