from __future__ import annotations

from datetime import datetime

from pydantic import Field

from backend.schemas.common import ApiModel
from backend.schemas.event import EventRead


class OverviewStats(ApiModel):
    total_events: int = Field(ge=0)
    normal_events: int = Field(ge=0)
    attack_events: int = Field(ge=0)
    unknown_events: int = Field(ge=0)
    by_severity: dict[str, int]
    by_event_type: dict[str, int]
    by_source: dict[str, int] = Field(default_factory=dict)
    recent_events: list[EventRead]
    generated_at: datetime
