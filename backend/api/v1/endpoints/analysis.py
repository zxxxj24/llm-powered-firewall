from __future__ import annotations

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from backend.api.deps import DbSession
from backend.core.exceptions import AppError
from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.models.service_control import ServiceControl, ServiceObservation
from backend.policy.web_alerts import directory_alert_id
from backend.policy.web_evidence import outcome
from backend.schemas.analysis import AnalysisRequestListResponse, AnalysisRequestRead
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


@router.get(
    "/requests/{analysis_id}",
    response_model=AnalysisRequestRead,
    summary="Get one LLM review request",
)
def get_analysis_request(analysis_id: str, db: DbSession) -> AnalysisRequestRead:
    try:
        from uuid import UUID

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
    return detail
