"""The complete allowlist of data crossing the model boundary."""

from hashlib import sha256
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

CONTRACT = "decision-v2"
PROMPT_VERSION = "web-review-v1"


class WebSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    schema_version: Literal["context-v1"] = "context-v1"
    signal: Literal["repeated_not_found"] = "repeated_not_found"
    window_seconds: Literal[60] = 60
    observed_count: int = Field(ge=0, le=5001)
    not_found_count: int = Field(ge=0, le=5001)
    distinct_not_found_paths: int = Field(ge=0, le=5001)
    success_count: int = Field(ge=0, le=5001)
    truncated: bool
    waf_coverage: Literal["unavailable"] = "unavailable"

    def digest(self) -> str:
        return sha256(self.model_dump_json().encode()).hexdigest()

    def eligible(self) -> bool:
        return not self.truncated and self.not_found_count >= 4 and self.distinct_not_found_paths >= 3


class WebRecommendation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    action: Literal["allow", "monitor", "rate_limit", "challenge"]
    reason: str = Field(min_length=1, max_length=600)
    feature_refs: list[Literal["not_found_count", "distinct_not_found_paths", "success_count"]] = Field(
        min_length=1, max_length=3
    )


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
