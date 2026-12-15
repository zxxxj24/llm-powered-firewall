"""Operator feedback and bounded Web false-positive exceptions."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, func, text
from sqlalchemy.orm import Mapped, mapped_column

from backend.db.base import Base


class WebException(Base):
    __tablename__ = "web_exceptions"

    exception_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    service_id: Mapped[str] = mapped_column(String(64))
    signal: Mapped[str] = mapped_column(String(32))
    route_group: Mapped[str] = mapped_column(String(64))
    automation_kind: Mapped[str | None] = mapped_column(String(32))
    referrer_kind: Mapped[str | None] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(64))
    source_analysis_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("analysis_requests.analysis_id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.clock_timestamp())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        CheckConstraint("expires_at > created_at", name="ck_web_exceptions_expiry"),
        Index(
            "ix_web_exceptions_active",
            "service_id", "signal", "expires_at",
            postgresql_where=text("revoked_at IS NULL"),
        ),
    )


class WebReviewFeedback(Base):
    __tablename__ = "web_review_feedback"

    feedback_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    analysis_id: Mapped[UUID] = mapped_column(
        ForeignKey("analysis_requests.analysis_id", ondelete="CASCADE"), index=True
    )
    service_id: Mapped[str] = mapped_column(String(64))
    disposition: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text)
    operator: Mapped[str] = mapped_column(String(64))
    exception_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("web_exceptions.exception_id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.clock_timestamp())

    __table_args__ = (
        CheckConstraint(
            "disposition IN ('false_positive', 'true_positive')",
            name="ck_web_review_feedback_disposition",
        ),
        Index("ix_web_review_feedback_analysis", "analysis_id", "created_at"),
    )
