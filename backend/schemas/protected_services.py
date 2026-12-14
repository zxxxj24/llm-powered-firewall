from pydantic import AwareDatetime, BaseModel


class ProtectedRouteRead(BaseModel):
    route_group: str
    requests: int
    trusted_session_requests: int
    waf_complete_requests: int
    status_counts: dict[str, int]
    baseline_peer_sessions: int
    baseline_p95_per_half: int | None
    affected_previously_healthy_sessions: int
    investigate_service_fault: bool
    deviating_sessions: int


class ProtectedServiceRead(BaseModel):
    service_id: str
    observed_at: AwareDatetime
    window_seconds: int
    baseline_seconds: int
    truncated: bool
    routes: list[ProtectedRouteRead]
