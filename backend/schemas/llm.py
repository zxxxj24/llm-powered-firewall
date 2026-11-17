"""LLM verdict contract.

A verdict is *evidence for the policy centre*, not a command.  The policy centre
validates it and decides whether a policy is justified; ``recommended_action`` is
recorded for audit only and is never executed as an instruction.

``llm_confidence`` here is produced by the model and is deliberately separate
from the event confidence that drove the routing decision.  The two are never
written into each other.
"""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import Field, field_validator

from backend.schemas.common import ApiModel

LLMVerdict = Literal["benign", "suspicious", "malicious", "unknown"]
RecommendedAction = Literal["allow", "alert", "block", "review"]


class LLMVerdictCreate(ApiModel):
    analysis_id: UUID | None = None
    event_id: str = Field(min_length=1, max_length=128)
    llm_verdict: LLMVerdict
    llm_confidence: float = Field(ge=0.0, le=1.0)
    attack_type: str | None = Field(default=None, max_length=64)
    severity: int | None = Field(default=None, ge=0, le=10)
    rationale: str = Field(min_length=1, max_length=4000)
    evidence_refs: list[str] = Field(default_factory=list, max_length=50)
    recommended_action: RecommendedAction = "review"
    model: str = Field(min_length=1, max_length=64)
    prompt_version: str = Field(min_length=1, max_length=32)
    input_hash: str | None = Field(default=None, max_length=128)

    @field_validator("evidence_refs")
    @classmethod
    def _strip_refs(cls, value: list[str]) -> list[str]:
        refs = [item.strip() for item in value if item and item.strip()]
        if len(refs) != len(set(refs)):
            raise ValueError("evidence_refs must not contain duplicates")
        return refs


class LLMVerdictRead(ApiModel):
    analysis_id: UUID
    event_id: str
    llm_verdict: LLMVerdict
    llm_confidence: float
    policy_id: UUID | None = None
    policy_state: str | None = None
    accepted: bool
    reason: str
