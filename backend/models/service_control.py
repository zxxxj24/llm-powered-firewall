"""Evidence and authorization for service-scoped HTTP controls."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, String, false, func, text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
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
    permission_decision: Mapped[str | None] = mapped_column(String(16))
    route_group: Mapped[str | None] = mapped_column(String(64))
    missing_resource_state: Mapped[str | None] = mapped_column(String(12))
    # Service-reported context.  These are independent evidence only; they do
    # not authorize a control and are never used to bypass WAF inspection.
    automation_kind: Mapped[str | None] = mapped_column(String(32))
    referrer_kind: Mapped[str | None] = mapped_column(String(16))
    resource_units: Mapped[int | None] = mapped_column(Integer)
    profile_only: Mapped[bool] = mapped_column(server_default=false())
    ingested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_service_observations_window", "service_id", "session_id", "handled_at"),
        Index("ix_service_observations_request", "service_id", "request_id"),
        Index("ix_service_observations_routes", "service_id", "handled_at",
              postgresql_where=text("route_group IS NOT NULL")),
        Index("ix_service_observations_route_window", "service_id", "route_group", "handled_at",
              postgresql_where=text("route_group IS NOT NULL")),
        CheckConstraint("NOT profile_only OR (route_group IS NOT NULL AND permission_decision IS NULL)",
                        name="ck_service_observation_profile"),
        CheckConstraint("automation_kind IS NULL OR automation_kind IN "
                        "('health_check', 'monitor', 'integration_test')",
                        name="ck_service_observation_automation"),
        CheckConstraint("referrer_kind IS NULL OR referrer_kind IN ('external', 'internal', 'none')",
                        name="ck_service_observation_referrer"),
        CheckConstraint("resource_units IS NULL OR (resource_units >= 0 AND resource_units <= 1000000)",
                        name="ck_service_observation_resource_units"),
        CheckConstraint("missing_resource_state IS NULL OR (status_code = 404 AND path_key IS NOT NULL "
                        "AND missing_resource_state IN ('retired', 'unlisted') AND NOT profile_only)",
                        name="ck_missing_resource_state"),
        CheckConstraint(
            "permission_decision IS NULL OR (session_id IS NOT NULL AND path_key IS NOT NULL AND "
            "((permission_decision = 'allowed' AND status_code = 200) OR "
            "(permission_decision IN ('denied', 'expired_share', 'revoked_grant') AND status_code = 403)))",
            name="ck_service_observation_permission",
        ),
    )


class DirectoryPublication(Base):
    __tablename__ = "service_directory_publications"

    service_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    request_id: Mapped[UUID] = mapped_column(primary_key=True)
    session_id: Mapped[UUID]
    directory_version: Mapped[str] = mapped_column(String(64))
    served_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.clock_timestamp())
    path_keys: Mapped[list[str]] = mapped_column(ARRAY(String(64)))

    __table_args__ = (
        Index("ix_directory_publications_window", "service_id", "session_id", "served_at"),
    )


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
    approval_evidence: Mapped[dict | None] = mapped_column(JSONB)
    comparison_observation_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("service_observations.observation_id")
    )
    comparison_registered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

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
