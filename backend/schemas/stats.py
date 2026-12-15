from __future__ import annotations

from datetime import datetime
from typing import Literal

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


class ThreatBucket(ApiModel):
    starts_at: datetime
    ends_at: datetime
    attacks: int
    behavioral_alerts: int
    waf_rejections: int


class ThreatActivity(ApiModel):
    window: Literal["24h", "7d", "30d"]
    starts_at: datetime
    generated_at: datetime
    buckets: list[ThreatBucket]
    attack_types: dict[str, int]
    attack_sources: dict[str, int]
    by_severity: dict[str, int]
    total_events: int
    high_severity_attacks: int
