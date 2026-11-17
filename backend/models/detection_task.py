"""Detection-task metadata for the three phase-2 engines.

Raw engine output stays on disk (data/raw/<engine>/<task_id>).  PostgreSQL
stores only task metadata, parsed unified events and file references.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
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


class DetectionTask(Base):
    __tablename__ = "detection_tasks"

    task_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    engine: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    input_type: Mapped[str] = mapped_column(String(16), nullable=False)
    input_reference: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    engine_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    raw_output_path: Mapped[str] = mapped_column(String(512), nullable=False)
    parsed_event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    alert_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    run_metadata: Mapped[dict | None] = mapped_column(JSONType, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )

    __table_args__ = (
        CheckConstraint(
            "engine IN ('suricata', 'zeek', 'coraza')",
            name="ck_detection_tasks_engine",
        ),
        CheckConstraint(
            "input_type IN ('pcap', 'http')",
            name="ck_detection_tasks_input_type",
        ),
        CheckConstraint(
            "status IN ('pending', 'running', 'succeeded', 'failed')",
            name="ck_detection_tasks_status",
        ),
        Index("ix_detection_tasks_engine_created_at", "engine", "created_at"),
        Index("ix_detection_tasks_status_created_at", "status", "created_at"),
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<DetectionTask {self.task_id} {self.engine} {self.status}>"
