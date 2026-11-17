from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import Field

from backend.schemas.common import ApiModel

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
    created_at: datetime
    updated_at: datetime


class AnalysisRequestListResponse(ApiModel):
    items: list[AnalysisRequestRead]
    total: int = Field(ge=0)
