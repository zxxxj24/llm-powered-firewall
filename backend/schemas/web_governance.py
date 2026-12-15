from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import ConfigDict, Field, model_validator

from backend.schemas.common import ApiModel


class ReviewFeedbackCreate(ApiModel):
    model_config = ConfigDict(extra="forbid")

    disposition: Literal["false_positive", "true_positive"] = "false_positive"
    reason: str = Field(min_length=1, max_length=500)
    create_exception: bool = True
    ttl_seconds: int | None = Field(default=None, ge=60, le=86400)
    operator: str = Field(default="operator", min_length=1, max_length=64)

    @model_validator(mode="after")
    def _check_disposition(self):
        if self.disposition != "false_positive" and self.create_exception:
            raise ValueError("Only a false positive can create an exception")
        return self


class ReviewFeedbackRead(ApiModel):
    feedback_id: UUID
    analysis_id: UUID
    service_id: str
    disposition: str
    reason: str
    operator: str
    exception_id: UUID | None = None
    exception_expires_at: datetime | None = None
    created_at: datetime


class WebExceptionRead(ApiModel):
    exception_id: UUID
    service_id: str
    signal: str
    route_group: str
    automation_kind: str | None = None
    referrer_kind: str | None = None
    reason: str
    created_by: str
    source_analysis_id: UUID | None = None
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None
