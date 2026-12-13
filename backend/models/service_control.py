"""Evidence and authorization for service-scoped HTTP controls."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, func, text
from sqlalchemy.orm import Mapped, mapped_column

from backend.db.base import Base


class ServiceObservation(Base):
    __tablename__ = "service_observations"

    observation_id: Mapped[UUID] = mapped_column(primary_key=True)
    service_id: Mapped[str] = mapped_column(String(64))
    session_id: Mapped[UUID | None]
    request_id: Mapped[UUID]
    handled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    status_code: Mapped[int] = mapped_column(server_default="200")
    path_key: Mapped[str | None] = mapped_column(String(64))
    ingested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (Index("ix_service_observations_window", "service_id", "session_id", "handled_at"),)


class ServiceControl(Base):
    __tablename__ = "service_controls"

    control_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    service_id: Mapped[str] = mapped_column(String(64))
    session_id: Mapped[UUID]
    evidence_observation_id: Mapped[UUID] = mapped_column(
        ForeignKey("service_observations.observation_id"), unique=True
    )
    evidence_count: Mapped[int]
    state: Mapped[str] = mapped_column(String(16))
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    loaded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_id: Mapped[UUID | None] = mapped_column(ForeignKey("analysis_requests.analysis_id"), unique=True)
    first_limited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_limited_request_id: Mapped[UUID | None]
    restored_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    restored_request_id: Mapped[UUID | None]

    __table_args__ = (
        CheckConstraint(
            "state IN ('approved', 'active', 'expired', 'revoked')", name="ck_service_controls_state"
        ),
        CheckConstraint("expires_at > approved_at", name="ck_service_controls_expiry"),
        Index("ix_service_controls_subject", "service_id", "session_id", "approved_at"),
        Index(
            "uq_service_controls_open",
            "service_id",
            "session_id",
            unique=True,
            postgresql_where=text("state IN ('approved', 'active')"),
        ),
    )
