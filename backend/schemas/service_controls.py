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

    @model_validator(mode="after")
    def _check_resource_observation(self):
        if self.status_code == 404 and self.path_key is None:
            raise ValueError("404 observations require a hashed path key")
        return self


class RateLimitHit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: UUID
    session_id: UUID
    enforced_at: AwareDatetime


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
