"""Phase-3 policy and enforcement audit models.

The policy centre records *why* a decision was made; the executor records
*what* was actually applied and whether it succeeded.  A policy row is never
proof that traffic was blocked: only an applied enforcement plus an independent
target-side observation provides that proof.

Dynamic policy state machine (Step 1)::

    proposed -> pending -> validated -> approved -> active -> expired/revoked

Only ``approved`` may be consumed by an executor.  ``pending`` and ``validated``
exist so that a proposal can be refused before it ever reaches the data plane.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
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


class Policy(Base):
    __tablename__ = "policies"

    policy_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    state: Mapped[str] = mapped_column(String(24), nullable=False, default="pending", index=True)
    selector: Mapped[dict] = mapped_column(JSONType, nullable=False)
    ttl_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    evidence_event_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    dedupe_key: Mapped[str | None] = mapped_column(String(160), nullable=True, index=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint("action IN ('block', 'alert', 'allow')", name="ck_policies_action"),
        CheckConstraint(
            "state IN ('proposed', 'pending', 'validated', 'approved', 'active', "
            "'expired', 'revoked', 'revoke_requested', 'failed')",
            name="ck_policies_state",
        ),
        CheckConstraint("ttl_seconds >= 1 AND ttl_seconds <= 86400", name="ck_policies_ttl"),
        Index("ix_policies_state_created_at", "state", "created_at"),
        Index("ix_policies_source_created_at", "source", "created_at"),
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Policy {self.policy_id} {self.action} {self.state}>"


class PolicyEnforcement(Base):
    __tablename__ = "policy_enforcements"

    enforcement_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    policy_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("policies.policy_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    executor: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[str] = mapped_column(String(256), nullable=False)
    state: Mapped[str] = mapped_column(String(24), nullable=False, default="pending", index=True)
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    result: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "state IN ('pending', 'applied', 'failed', 'revoked', 'expired')",
            name="ck_policy_enforcements_state",
        ),
        Index("ix_policy_enforcements_policy_state", "policy_id", "state"),
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<PolicyEnforcement {self.enforcement_id} {self.state}>"
