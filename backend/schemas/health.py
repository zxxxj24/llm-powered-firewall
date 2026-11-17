from __future__ import annotations

from datetime import datetime

from pydantic import Field

from backend.schemas.common import ApiModel


class HealthResponse(ApiModel):
    status: str = "ok"
    service: str
    version: str
    environment: str
    timestamp: datetime
    uptime_seconds: float = Field(ge=0)


class ReadyResponse(ApiModel):
    status: str
    database: str
    timestamp: datetime
    detail: str | None = None
