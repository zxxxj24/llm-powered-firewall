"""Operator evidence. This contract is separate from the model request."""

from typing import Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, Field

LimitWafState = Literal["no_match", "matched", "interrupted", "incomplete", "missing"]


class FieldEvidence(BaseModel):
    source: str
    request_ids: list[UUID]


class ReceiptEvidence(BaseModel):
    status_code: int
    returned_at: AwareDatetime
    response_bytes: int | None = None


class ApplicationEvidence(BaseModel):
    status_code: int
    handled_at: AwareDatetime
    trusted_session: bool
    route_group: str | None
    permission_decision: str | None
    resource_ref: str | None = None


class RuleEvidence(BaseModel):
    coraza_transaction_id: str
    observed_at: AwareDatetime
    complete: bool
    interrupted: bool
    rule_ids: list[int]


class DirectoryEvidence(BaseModel):
    directory_version: str
    served_at: AwareDatetime
    link_count: int


class HttpRequestExcerpt(BaseModel):
    protocol: str | None
    headers: dict[str, list[str]]
    body_bytes: int | None
    query_omitted: bool


class OperatorHttpAudit(BaseModel):
    request: dict[str, Any]
    response: dict[str, Any] | None = None
    connection: dict[str, Any]
    rule_messages: list[str] = Field(default_factory=list)


class RequestEvidence(BaseModel):
    request_id: UUID
    ingress: ReceiptEvidence | None
    application: list[ApplicationEvidence]
    waf: RuleEvidence | None
    directory: DirectoryEvidence | None
    request_method: str | None = None
    request_path: str | None = None
    request_excerpt: HttpRequestExcerpt | None = None
    operator_http_audit: OperatorHttpAudit | None = None
    operator_audit_status: Literal["disabled", "unavailable", "available"] | None = None


class ReviewEvidence(BaseModel):
    analysis_id: UUID
    anchor_request_id: UUID | None
    snapshot_at: AwareDatetime | None
    summary_hash: str | None
    fields: dict[str, FieldEvidence] | None
    values: dict[str, Any]
    requests: list[RequestEvidence]
    referenced_requests: int
    status: str
    recommendation: str | None
    decision_action: str | None
    validation_result: str | None
    decided_at: AwareDatetime | None
    control_id: UUID | None


class ApprovalEvidence(BaseModel):
    method: Literal["recent_session_successes", "verified_web_review", "verified_permission_review"]
    window_start: AwareDatetime
    evidence_request_ids: list[UUID]
    checks: list[str]


class ApprovalSample(BaseModel):
    request_id: UUID
    is_anchor: bool = False
    application: ApplicationEvidence | None = None
    ingress: ReceiptEvidence | None = None
    waf_state: LimitWafState = "missing"


class ControlBehaviorEvidence(BaseModel):
    request_count: int
    first_at: AwareDatetime | None
    last_at: AwareDatetime | None
    status_counts: dict[int, int]
    route_counts: dict[str, int]
    unknown_route_count: int
    distinct_missing_resources: int
    permission_checks: int
    permission_denials: int
    waf_complete: int
    waf_matches: int
    waf_interruptions: int
    peer_sessions: int | None
    peer_5xx_sessions: int | None
    truncated: bool


class OutcomeEvidence(BaseModel):
    state: Literal["unrecorded", "pending", "conflict", "confirmed"]
    request_id: UUID | None
    observed_at: AwareDatetime | None
    ingress_status: int | None = None
    application_status: int | None = None
    route_group: str | None = None


class ControlEvidence(BaseModel):
    control_id: UUID
    service_id: str
    state: str
    approved_at: AwareDatetime
    loaded_at: AwareDatetime | None
    expires_at: AwareDatetime
    revoked_at: AwareDatetime | None
    evidence_count: int
    subject_scope: Literal["session"] = "session"
    approval: ApprovalEvidence | None
    approval_samples: list[ApprovalSample]
    behavior: ControlBehaviorEvidence | None
    review_id: UUID | None
    first_limit_waf: LimitWafState = "missing"
    first_limit: OutcomeEvidence
    comparison: OutcomeEvidence
    recovery: OutcomeEvidence


class ControlEvidenceRow(BaseModel):
    control_id: UUID
    state: str
    approved_at: AwareDatetime
    review_id: UUID | None


class WafRejectionRow(RuleEvidence):
    request_id: UUID | None
    ingress_status: int | None
