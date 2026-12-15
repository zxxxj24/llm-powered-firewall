"""Queued low-confidence events awaiting LLM review.

The queue is deliberately separate from ``policies``: an event can be
low-confidence without yet having a policy.  The LLM worker writes its verdict
back here; the policy centre decides later whether a policy is justified.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from backend.db.base import Base

JSONType = JSON().with_variant(JSONB(astext_type=Text()), "postgresql")


class AnalysisRequest(Base):
    __tablename__ = "analysis_requests"

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    event_id: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    # Legacy name, kept so old rows/clients keep working.
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    # Frozen at enqueue time; never overwritten by the LLM verdict.
    event_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    # Produced by the LLM verdict; never used to re-drive event routing.
    llm_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    llm_verdict: Mapped[str | None] = mapped_column(String(16), nullable=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="queued", server_default="queued", index=True
    )
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    request_payload: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    response: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    prompt_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
    contract_version: Mapped[str | None] = mapped_column(String(16))
    anchor_observation_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("service_observations.observation_id")
    )
    deadline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    claim_token: Mapped[uuid.UUID | None]
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(Integer, server_default="0")
    summary_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    summary_hash: Mapped[str | None] = mapped_column(String(64))
    decision_action: Mapped[str | None] = mapped_column(String(16))
    failure_reason: Mapped[str | None] = mapped_column(String(40))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    inference: Mapped[dict | None] = mapped_column(JSONType)
    evidence_snapshot: Mapped[dict | None] = mapped_column(JSONType)
    # Risk is an additional triage field.  It is never written into either
    # event confidence or LLM confidence.
    risk_score: Mapped[int | None] = mapped_column(Integer)
    risk_band: Mapped[str | None] = mapped_column(String(16))
    risk_factors: Mapped[dict | None] = mapped_column(JSONType)

    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'processing', 'completed', 'failed', 'skipped')",
            name="ck_analysis_requests_status",
        ),
        CheckConstraint(
            "event_confidence IS NULL OR (event_confidence >= 0 AND event_confidence <= 1)",
            name="ck_analysis_requests_event_confidence",
        ),
        CheckConstraint(
            "llm_confidence IS NULL OR (llm_confidence >= 0 AND llm_confidence <= 1)",
            name="ck_analysis_requests_llm_confidence",
        ),
        CheckConstraint(
            "llm_verdict IS NULL OR "
            "llm_verdict IN ('benign', 'suspicious', 'malicious', 'unknown')",
            name="ck_analysis_requests_llm_verdict",
        ),
        CheckConstraint(
            "risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)",
            name="ck_analysis_requests_risk_score",
        ),
        CheckConstraint(
            "risk_band IS NULL OR risk_band IN ('low', 'medium', 'high')",
            name="ck_analysis_requests_risk_band",
        ),
        Index("ix_analysis_requests_status_created_at", "status", "created_at"),
        Index("ix_analysis_requests_contract_status_created", "contract_version", "status", "created_at"),
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<AnalysisRequest {self.analysis_id} {self.event_id} {self.status}>"
