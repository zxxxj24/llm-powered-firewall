from __future__ import annotations

from datetime import datetime
from ipaddress import ip_address
from typing import Any, Literal
from uuid import UUID

from pydantic import Field, field_validator

from backend.schemas.common import ApiModel

PolicyAction = Literal["block", "alert", "allow"]
PolicyState = Literal[
    "proposed",
    "pending",
    "validated",
    "approved",
    "active",
    "expired",
    "revoked",
    "revoke_requested",
    "failed",
]
EnforcementState = Literal["pending", "applied", "failed", "revoked", "expired"]


class PolicySelector(ApiModel):
    src_ip: str
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: Literal["tcp", "udp", "any"] = "any"
    direction: Literal["wan_to_lan", "lan_to_wan", "both"] = "both"

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _validate_ip(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        try:
            return str(ip_address(value))
        except ValueError as exc:
            raise ValueError("must be a valid IPv4/IPv6 address") from exc


class PolicyCreate(ApiModel):
    name: str = Field(min_length=3, max_length=128)
    action: Literal["block", "alert"] = "block"
    ttl_seconds: int = Field(default=300, ge=30, le=86400)
    priority: int = Field(default=100, ge=1, le=1000)
    reason: str = Field(min_length=5, max_length=2000)
    selector: PolicySelector
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class PolicyRead(ApiModel):
    policy_id: UUID
    name: str
    source: str
    action: PolicyAction
    state: PolicyState
    selector: dict[str, Any]
    ttl_seconds: int
    priority: int
    enabled: bool
    reason: str
    confidence: float | None
    created_by: str
    evidence_event_id: str | None
    dedupe_key: str | None
    last_error: str | None
    created_at: datetime
    updated_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None


class PolicyListResponse(ApiModel):
    items: list[PolicyRead]
    total: int = Field(ge=0)


class PolicyEnforcementRead(ApiModel):
    enforcement_id: UUID
    policy_id: UUID
    executor: str
    target: str
    state: EnforcementState
    requested_at: datetime
    applied_at: datetime | None
    expires_at: datetime | None
    revoked_at: datetime | None
    attempts: int
    result: dict[str, Any] | None
    error_message: str | None
    created_at: datetime


class PolicyEnforcementListResponse(ApiModel):
    items: list[PolicyEnforcementRead]
    total: int = Field(ge=0)
