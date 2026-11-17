"""First-version unified security event model.

This is intentionally the only persisted business entity in phase 1.  The
JSONB columns reserve room for collector-specific raw payloads and future
normalisation output without committing to a detector schema yet.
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
    SmallInteger,
    String,
    Text,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from backend.db.base import Base

JSONType = JSON().with_variant(JSONB(astext_type=Text()), "postgresql")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    event_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    protocol: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    src_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    dst_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    direction: Mapped[str | None] = mapped_column(String(16), nullable=True)
    severity: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0, index=True)
    label: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    attack_type: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # Phase-3 realtime provenance.  Offline phase-2 rows keep these fields NULL
    # except for collector="offline" when written by the task service.
    collector: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    ingest_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ingress_interface: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    traffic_direction: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    action: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    verdict: Mapped[str | None] = mapped_column(String(16), nullable=True)
    # Platform confidence is deliberately not the engine's native priority /
    # severity.  It is computed from rule identity plus native evidence.
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    # Explicit name for the event confidence that drives routing.  ``confidence``
    # above is kept as a legacy compatibility column; the two are always written
    # with the same value for event confidence and never receive llm_confidence.
    event_confidence: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    decision_route: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    analysis_status: Mapped[str | None] = mapped_column(
        String(16), nullable=True, default="not_required", server_default="not_required", index=True
    )
    # Legacy generic field.  New code also writes the engine-specific fields
    # below; ``flow_id`` is kept for old clients and historical rows only.
    flow_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    suricata_flow_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    zeek_uid: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    coraza_transaction_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True, index=True
    )
    raw_ref: Mapped[str | None] = mapped_column(String(512), nullable=True)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("policies.policy_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    raw_data: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    normalized_data: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    detection_task_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("detection_tasks.task_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        CheckConstraint("severity >= 0 AND severity <= 10", name="ck_security_events_severity_range"),
        CheckConstraint(
            "label IN ('normal', 'attack', 'unknown')",
            name="ck_security_events_label",
        ),
        CheckConstraint(
            "action IS NULL OR action IN ('alert', 'allow', 'block', 'reject', 'observe')",
            name="ck_security_events_action",
        ),
        CheckConstraint(
            "verdict IS NULL OR verdict IN ('accepted', 'dropped', 'rejected', 'unknown')",
            name="ck_security_events_verdict",
        ),
        CheckConstraint(
            "confidence IS NULL OR (confidence >= 0 AND confidence <= 1)",
            name="ck_security_events_confidence",
        ),
        CheckConstraint(
            "event_confidence IS NULL OR (event_confidence >= 0 AND event_confidence <= 1)",
            name="ck_security_events_event_confidence",
        ),
        CheckConstraint(
            "decision_route IS NULL OR decision_route IN ('auto_block', 'llm_review', 'record')",
            name="ck_security_events_decision_route",
        ),
        CheckConstraint(
            "analysis_status IS NULL OR analysis_status IN "
            "('not_required', 'queued', 'processing', 'completed', 'failed', 'skipped')",
            name="ck_security_events_analysis_status",
        ),
        Index("ix_security_events_label_event_time", "label", "event_time"),
        Index("ix_security_events_src_ip_event_time", "src_ip", "event_time"),
        Index("ix_security_events_source_event_time", "source", "event_time"),
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<SecurityEvent {self.event_id} {self.label} severity={self.severity}>"
