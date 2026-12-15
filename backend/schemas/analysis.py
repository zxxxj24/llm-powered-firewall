from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field

from backend.schemas.common import ApiModel
from backend.schemas.web_governance import ReviewFeedbackRead
from backend.schemas.web_review import InferenceRead

AnalysisStatus = Literal["queued", "processing", "completed", "failed", "skipped"]


class AnalysisRequestRead(ApiModel):
    analysis_id: UUID
    event_id: str
    source: str
    confidence: float | None
    event_confidence: float | None = None
    llm_confidence: float | None = None
    llm_verdict: Literal["benign", "suspicious", "malicious", "unknown"] | None = None
    status: AnalysisStatus
    reason: str | None
    request_payload: dict[str, Any] | None
    response: dict[str, Any] | None
    model: str | None
    prompt_version: str | None
    contract_version: str | None = None
    deadline_at: datetime | None = None
    summary_hash: str | None = None
    decision_action: str | None = None
    failure_reason: str | None = None
    anchor_request_id: UUID | None = None
    route_group: str | None = None
    directory_alert_event_id: str | None = None
    directory_version: str | None = None
    control_id: UUID | None = None
    control_state: str | None = None
    actual_action: Literal["rate_limit", "unchanged"] | None = None
    recovery_verified: bool = False
    first_limited_request_id: UUID | None = None
    started_at: datetime | None = None
    summary_at: datetime | None = None
    decided_at: datetime | None = None
    approved_at: datetime | None = None
    loaded_at: datetime | None = None
    first_limited_at: datetime | None = None
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    restored_at: datetime | None = None
    restored_request_id: UUID | None = None
    inference: InferenceRead | None = None
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_band: Literal["low", "medium", "high"] | None = None
    risk_factors: dict[str, Any] | None = None
    feedback: ReviewFeedbackRead | None = None
    created_at: datetime
    updated_at: datetime


class AnalysisRequestListResponse(ApiModel):
    items: list[AnalysisRequestRead]
    total: int = Field(ge=0)
