"""The complete allowlist of data crossing the model boundary."""

from hashlib import sha256
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, TypeAdapter

CONTRACT = "decision-v2"
# Keep a one-second margin below the nominal ten-second boundary so a
# single-target sequence that is measured between the first and last completed
# observations is not dropped solely because of observation scheduling.
PERSISTENT_TARGET_MS = 9_000
PROMPT_VERSIONS = {
    "context-v1": "web-review-v1",
    "context-v2": "web-review-v2",
    "context-v3": "web-review-v3",
    "context-v4": "web-behavior-review-v2",
    "permission-context-v1": "web-permission-review-v1",
    "permission-context-v2": "web-permission-review-v2",
    "route-deviation-v1": "web-route-review-v1",
}


class _Summary(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    schema_version: str

    def digest(self) -> str:
        return sha256(self.model_dump_json().encode()).hexdigest()


class _SessionSummary(_Summary):
    signal: Literal["repeated_not_found"] = "repeated_not_found"
    window_seconds: Literal[60] = 60
    observed_count: int = Field(ge=0, le=5001)
    not_found_count: int = Field(ge=0, le=5001)
    distinct_not_found_paths: int = Field(ge=0, le=5001)
    success_count: int = Field(ge=0, le=5001)
    truncated: bool

    def eligible(self) -> bool:
        return not self.truncated and self.not_found_count >= 4 and self.distinct_not_found_paths >= 3


class LegacyWebSummary(_SessionSummary):
    schema_version: Literal["context-v1"] = "context-v1"
    waf_coverage: Literal["unavailable"] = "unavailable"


class CorazaWebSummary(_SessionSummary):
    schema_version: Literal["context-v2"] = "context-v2"
    waf_coverage: Literal["unknown", "partial", "complete"]
    waf_no_match_count: int = Field(ge=0, le=5001)
    waf_matched_count: int = Field(ge=0, le=5001)
    waf_unknown_count: int = Field(ge=0, le=5001)
    waf_rule_ids: list[Annotated[int, Field(ge=1, le=999_999_999)]] = Field(max_length=16)


class WebSummary(CorazaWebSummary):
    schema_version: Literal["context-v3"] = "context-v3"
    served_link_404_count: int = Field(ge=0, le=5001)
    unknown_link_404_count: int = Field(ge=0, le=5001)


class WebBehaviorSummary(WebSummary):
    schema_version: Literal["context-v4"] = "context-v4"
    retired_404_count: int = Field(ge=0, le=5001)
    unlisted_404_count: int = Field(ge=0, le=5001)
    distinct_unlisted_paths: int = Field(ge=0, le=5001)
    unlisted_span_ms: int = Field(ge=0, le=60_000)
    distinct_retired_paths: int = Field(default=0, ge=0, le=5001)
    retired_span_ms: int = Field(default=0, ge=0, le=60_000)

    def persistent_target(self) -> bool:
        return self.distinct_unlisted_paths == 1 and self.unlisted_404_count >= 4 and self.unlisted_span_ms >= PERSISTENT_TARGET_MS

    def rapid_unlisted(self) -> bool:
        return self.distinct_unlisted_paths >= 3 and self.unlisted_404_count >= 4 and self.unlisted_span_ms <= 2_000

    def retired_burst(self) -> bool:
        return (
            not self.truncated and self.retired_404_count >= 4 and self.distinct_retired_paths >= 3
            and self.retired_span_ms <= 2_000
        )

    def eligible(self) -> bool:
        return super().eligible() or (not self.truncated and self.persistent_target())


class PermissionSummary(_Summary):
    schema_version: Literal["permission-context-v1"] = "permission-context-v1"
    signal: Literal["repeated_permission_denial"] = "repeated_permission_denial"
    window_seconds: Literal[60] = 60
    permission_denial_count: int = Field(ge=0, le=5001)
    distinct_denied_resources: int = Field(ge=0, le=5001)
    distinct_unexplained_resources: int = Field(ge=0, le=5001)
    expired_share_denial_count: int = Field(ge=0, le=5001)
    revoked_grant_denial_count: int = Field(ge=0, le=5001)
    permission_allowed_count: int = Field(ge=0, le=5001)
    truncated: bool

    def eligible(self) -> bool:
        return not self.truncated and self.permission_denial_count >= 3


class PermissionSummaryV2(PermissionSummary):
    schema_version: Literal["permission-context-v2"] = "permission-context-v2"


class RouteDeviationSummary(_Summary):
    schema_version: Literal["route-deviation-v1"] = "route-deviation-v1"
    signal: Literal["route_session_deviation"] = "route_session_deviation"
    window_seconds: Literal[60] = 60
    first_half_requests: int = Field(ge=0, le=20_000)
    second_half_requests: int = Field(ge=0, le=20_000)
    baseline_p95_per_half: int = Field(ge=1, le=20_000)
    baseline_peer_sessions: int = Field(ge=3, le=20_000)
    client_error_count: int = Field(ge=0, le=20_000)

    def eligible(self) -> bool:
        return min(self.first_half_requests, self.second_half_requests) >= max(4, 2 * self.baseline_p95_per_half)


StoredWebSummary = LegacyWebSummary | CorazaWebSummary | WebSummary | WebBehaviorSummary | PermissionSummary | PermissionSummaryV2 | RouteDeviationSummary
STORED_SUMMARY = TypeAdapter(Annotated[StoredWebSummary, Field(discriminator="schema_version")])


def prompt_version(summary: StoredWebSummary) -> str:
    return PROMPT_VERSIONS[summary.schema_version]


class WebRecommendation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    action: Literal["allow", "monitor", "rate_limit", "challenge"]
    reason: str = Field(min_length=1, max_length=600)
    feature_refs: list[Literal[
        "not_found_count", "distinct_not_found_paths", "success_count", "waf_coverage",
        "waf_no_match_count", "waf_matched_count", "waf_unknown_count", "waf_rule_ids",
        "served_link_404_count", "unknown_link_404_count",
    ]] = Field(min_length=1, max_length=3)


class PermissionFinding(WebRecommendation):
    action: Literal["monitor", "rate_limit"]
    assessment: Literal["suspicious", "explained", "inconclusive"]
    feature_refs: list[Literal[
        "permission_denial_count", "distinct_denied_resources", "distinct_unexplained_resources",
        "expired_share_denial_count", "revoked_grant_denial_count", "permission_allowed_count",
    ]] = Field(min_length=1, max_length=3)


class WebBehaviorFinding(WebRecommendation):
    action: Literal["monitor"]
    assessment: Literal["suspicious", "explained", "inconclusive"]
    feature_refs: list[Literal[
        "not_found_count", "retired_404_count", "distinct_retired_paths", "retired_span_ms",
        "unlisted_404_count", "distinct_unlisted_paths",
        "unlisted_span_ms", "served_link_404_count", "waf_matched_count",
    ]] = Field(min_length=1, max_length=3)


class RouteRecommendation(WebRecommendation):
    action: Literal["monitor", "rate_limit"]
    feature_refs: list[Literal[
        "first_half_requests", "second_half_requests", "baseline_p95_per_half",
        "baseline_peer_sessions", "client_error_count",
    ]] = Field(min_length=1, max_length=3)


class TokenUsage(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    cached_input_tokens: int | None = Field(default=None, ge=0)


class InferenceRead(BaseModel):
    provider: Literal["stub", "threshold", "deepseek", "openai"]
    started_at: AwareDatetime
    duration_ms: int = Field(ge=0)
    usage: TokenUsage | None = None
