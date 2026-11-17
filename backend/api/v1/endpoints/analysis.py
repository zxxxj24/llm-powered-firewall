from __future__ import annotations

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from backend.api.deps import DbSession
from backend.core.exceptions import AppError
from backend.models.analysis import AnalysisRequest
from backend.schemas.analysis import AnalysisRequestListResponse, AnalysisRequestRead

router = APIRouter(prefix="/analysis", tags=["analysis"])


@router.get(
    "/requests",
    response_model=AnalysisRequestListResponse,
    summary="List low-confidence events queued for LLM review",
)
def list_analysis_requests(
    db: DbSession,
    status: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> AnalysisRequestListResponse:
    filters = []
    if status:
        filters.append(AnalysisRequest.status == status)
    total = db.scalar(select(func.count()).select_from(AnalysisRequest).where(*filters)) or 0
    rows = db.scalars(
        select(AnalysisRequest)
        .where(*filters)
        .order_by(AnalysisRequest.created_at.desc())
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
    return AnalysisRequestRead.model_validate(row)
