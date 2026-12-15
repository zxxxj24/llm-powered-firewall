from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator


class HandledObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observation_id: UUID
    request_id: UUID
    session_id: UUID | None
    handled_at: AwareDatetime
    status_code: int = Field(default=200, ge=200, le=599)
    path_key: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    permission_decision: Literal["allowed", "denied", "expired_share", "revoked_grant"] | None = None
    route_group: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$")
    missing_resource_state: Literal["retired", "unlisted"] | None = None
    # Service-reported context.  The service is authenticated; these fields are
    # evidence only and never authorize a control by themselves.
    automation_kind: Literal["health_check", "monitor", "integration_test"] | None = None
    referrer_kind: Literal["external", "internal", "none"] | None = None
    resource_units: int | None = Field(default=None, ge=0, le=1_000_000)
    profile_only: bool = False

    @model_validator(mode="after")
    def _check_resource_observation(self):
        if self.profile_only and (self.route_group is None or self.permission_decision is not None):
            raise ValueError("Profile-only observations require a route group and no permission decision")
        if self.status_code == 404 and self.path_key is None and not self.profile_only:
            raise ValueError("404 observations require a hashed path key")
        if self.missing_resource_state is not None and (self.status_code != 404 or self.profile_only):
            raise ValueError("Missing resource state requires a resource 404 observation")
        if self.permission_decision is not None:
            expected_status = 200 if self.permission_decision == "allowed" else 403
            if self.session_id is None or self.path_key is None or self.status_code != expected_status:
                raise ValueError("Permission decisions require a verified session, resource key and matching status")
        return self


class RateLimitHit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: UUID
    session_id: UUID
    enforced_at: AwareDatetime


class PublishedDirectory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: UUID
    session_id: UUID
    directory_version: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,64}$")
    served_at: AwareDatetime
    path_keys: list[Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]] = Field(min_length=1, max_length=128)


class ControlRecovery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: UUID
    session_id: UUID
    handled_at: AwareDatetime


class ServiceControlRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    control_id: UUID
    service_id: str
    session_id: UUID
    evidence_observation_id: UUID
    evidence_count: int
    state: str
    approved_at: AwareDatetime
    expires_at: AwareDatetime
    loaded_at: AwareDatetime | None
    revoked_at: AwareDatetime | None
    review_id: UUID | None = None
    first_limited_at: AwareDatetime | None = None
    first_limited_request_id: UUID | None = None
    restored_at: AwareDatetime | None = None
    restored_request_id: UUID | None = None
