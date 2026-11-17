"""Shared Pydantic v2 models."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class ApiModel(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


class ErrorDetail(ApiModel):
    code: str
    message: str
    details: Any | None = None
    request_id: str | None = None


class ErrorResponse(ApiModel):
    error: ErrorDetail
