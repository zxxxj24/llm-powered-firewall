from __future__ import annotations

from datetime import datetime
from ipaddress import ip_address
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator

from backend.schemas.common import ApiModel

EventLabel = Literal["normal", "attack", "unknown"]
EventAction = Literal["alert", "allow", "block", "reject", "observe"]
EventVerdict = Literal["accepted", "dropped", "rejected", "unknown"]
DecisionRoute = Literal["auto_block", "llm_review", "record"]
AnalysisStatus = Literal[
    "not_required", "queued", "processing", "completed", "failed", "skipped"
]


class EventBase(ApiModel):
    event_id: str = Field(min_length=1, max_length=128)
    event_time: datetime
    source: str = Field(min_length=1, max_length=64)
    event_type: str = Field(min_length=1, max_length=64)
    protocol: str | None = Field(default=None, max_length=32)
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    direction: str | None = Field(default=None, max_length=16)
    severity: int = Field(ge=0, le=10)
    label: EventLabel
    attack_type: str | None = Field(default=None, max_length=64)
    collector: str | None = Field(default=None, max_length=32)
    ingest_time: datetime | None = None
    ingress_interface: str | None = Field(default=None, max_length=64)
    traffic_direction: str | None = Field(default=None, max_length=32)
    action: EventAction | None = None
    verdict: EventVerdict | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    decision_route: DecisionRoute | None = None
    analysis_status: AnalysisStatus | None = None
    flow_id: str | None = Field(default=None, max_length=64)
    suricata_flow_id: str | None = Field(default=None, max_length=64)
    zeek_uid: str | None = Field(default=None, max_length=64)
    coraza_transaction_id: str | None = Field(default=None, max_length=64)
    raw_ref: str | None = Field(default=None, max_length=512)
    raw_data: dict[str, Any] | None = None
    normalized_data: dict[str, Any] | None = None
    detection_task_id: UUID | None = None
    policy_id: UUID | None = None

    @field_validator("src_ip", "dst_ip", mode="before")
    @classmethod
    def _validate_ip(cls, value: Any) -> str | None:
        if value is None or value == "":
            return None
        try:
            return str(ip_address(str(value)))
        except ValueError as exc:
            raise ValueError("must be a valid IPv4/IPv6 address") from exc

    @field_validator(
        "protocol",
        "direction",
        "attack_type",
        "collector",
        "ingress_interface",
        "traffic_direction",
        "flow_id",
        "suricata_flow_id",
        "zeek_uid",
        "coraza_transaction_id",
        "raw_ref",
        mode="before",
    )
    @classmethod
    def _empty_string_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value


class EventCreate(EventBase):
    model_config = EventBase.model_config


class EventRead(EventBase):
    id: UUID
    created_at: datetime
    event_confidence: float | None = None
    disposition: str | None = None


class EventInvestigation(ApiModel):
    event: EventRead
    request_id: UUID | None = None
    web_review_id: UUID | None = None
    control_id: UUID | None = None
    review_action: str | None = None
    review_reason: str | None = None
    review_assessment: str | None = None
    reviewed_at: datetime | None = None


class EventListResponse(ApiModel):
    items: list[EventRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    pages: int = Field(ge=0)


class EventEvidenceResponse(ApiModel):
    event_id: str
    available: bool
    raw_ref: str | None = None
    raw_file: str | None = None
    raw_record_index: int | None = None
    detection_task_id: UUID | None = None
    reason: str | None = None
    content: str | None = None
