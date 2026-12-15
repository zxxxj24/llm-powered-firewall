"""Web context evidence, review risk, operator feedback and temporary exceptions."""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0019_web_context_risk_exceptions"
down_revision: str | None = "0018_web_attack_classification"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("service_observations", sa.Column("automation_kind", sa.String(32), nullable=True))
    op.add_column("service_observations", sa.Column("referrer_kind", sa.String(16), nullable=True))
    op.add_column("service_observations", sa.Column("resource_units", sa.Integer(), nullable=True))
    op.create_check_constraint(
        "ck_service_observation_automation", "service_observations",
        "automation_kind IS NULL OR automation_kind IN ('health_check', 'monitor', 'integration_test')",
    )
    op.create_check_constraint(
        "ck_service_observation_referrer", "service_observations",
        "referrer_kind IS NULL OR referrer_kind IN ('external', 'internal', 'none')",
    )
    op.create_check_constraint(
        "ck_service_observation_resource_units", "service_observations",
        "resource_units IS NULL OR (resource_units >= 0 AND resource_units <= 1000000)",
    )
    op.create_index(
        "ix_service_observations_route_window", "service_observations",
        ["service_id", "route_group", "handled_at"],
        postgresql_where=sa.text("route_group IS NOT NULL"),
    )

    op.add_column("analysis_requests", sa.Column("risk_score", sa.Integer(), nullable=True))
    op.add_column("analysis_requests", sa.Column("risk_band", sa.String(16), nullable=True))
    op.add_column(
        "analysis_requests", sa.Column("risk_factors", postgresql.JSONB(astext_type=sa.Text()), nullable=True)
    )
    op.create_check_constraint(
        "ck_analysis_requests_risk_score", "analysis_requests",
        "risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)",
    )
    op.create_check_constraint(
        "ck_analysis_requests_risk_band", "analysis_requests",
        "risk_band IS NULL OR risk_band IN ('low', 'medium', 'high')",
    )

    op.create_table(
        "web_exceptions",
        sa.Column("exception_id", sa.Uuid(), primary_key=True),
        sa.Column("service_id", sa.String(64), nullable=False),
        sa.Column("signal", sa.String(32), nullable=False),
        sa.Column("route_group", sa.String(64), nullable=False),
        sa.Column("automation_kind", sa.String(32), nullable=True),
        sa.Column("referrer_kind", sa.String(16), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column(
            "source_analysis_id", sa.Uuid(),
            sa.ForeignKey("analysis_requests.analysis_id", ondelete="SET NULL"), nullable=True,
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True),
            server_default=sa.func.clock_timestamp(), nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("expires_at > created_at", name="ck_web_exceptions_expiry"),
    )
    op.create_index(
        "ix_web_exceptions_active", "web_exceptions",
        ["service_id", "signal", "expires_at"],
        postgresql_where=sa.text("revoked_at IS NULL"),
    )

    op.create_table(
        "web_review_feedback",
        sa.Column("feedback_id", sa.Uuid(), primary_key=True),
        sa.Column(
            "analysis_id", sa.Uuid(),
            sa.ForeignKey("analysis_requests.analysis_id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("service_id", sa.String(64), nullable=False),
        sa.Column("disposition", sa.String(16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("operator", sa.String(64), nullable=False),
        sa.Column(
            "exception_id", sa.Uuid(),
            sa.ForeignKey("web_exceptions.exception_id", ondelete="SET NULL"), nullable=True,
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True),
            server_default=sa.func.clock_timestamp(), nullable=False,
        ),
        sa.CheckConstraint(
            "disposition IN ('false_positive', 'true_positive')",
            name="ck_web_review_feedback_disposition",
        ),
    )
    op.create_index(
        "ix_web_review_feedback_analysis", "web_review_feedback", ["analysis_id", "created_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_web_review_feedback_analysis", table_name="web_review_feedback")
    op.drop_table("web_review_feedback")
    op.drop_index("ix_web_exceptions_active", table_name="web_exceptions")
    op.drop_table("web_exceptions")

    op.drop_constraint("ck_analysis_requests_risk_band", "analysis_requests", type_="check")
    op.drop_constraint("ck_analysis_requests_risk_score", "analysis_requests", type_="check")
    op.drop_column("analysis_requests", "risk_factors")
    op.drop_column("analysis_requests", "risk_band")
    op.drop_column("analysis_requests", "risk_score")

    op.drop_index("ix_service_observations_route_window", table_name="service_observations")
    op.drop_constraint("ck_service_observation_resource_units", "service_observations", type_="check")
    op.drop_constraint("ck_service_observation_referrer", "service_observations", type_="check")
    op.drop_constraint("ck_service_observation_automation", "service_observations", type_="check")
    op.drop_column("service_observations", "resource_units")
    op.drop_column("service_observations", "referrer_kind")
    op.drop_column("service_observations", "automation_kind")
