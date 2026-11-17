"""add confidence routing and low-confidence LLM analysis queue

Revision ID: 0004_confidence_routing
Revises: 0003_realtime_gateway
Create Date: 2026-11-16

The three native engines keep their own detection semantics.  This migration
only adds platform-level routing metadata and a queue for events whose
confidence is too low to justify an automatic block.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_confidence_routing"
down_revision: str | None = "0003_realtime_gateway"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.add_column("security_events", sa.Column("confidence", sa.Float(), nullable=True))
    op.add_column(
        "security_events",
        sa.Column("decision_route", sa.String(length=16), nullable=True),
    )
    op.add_column(
        "security_events",
        sa.Column(
            "analysis_status",
            sa.String(length=16),
            server_default=sa.text("'not_required'"),
            nullable=True,
        ),
    )
    op.create_check_constraint(
        "ck_security_events_confidence",
        "security_events",
        "confidence IS NULL OR (confidence >= 0 AND confidence <= 1)",
    )
    op.create_check_constraint(
        "ck_security_events_decision_route",
        "security_events",
        "decision_route IS NULL OR decision_route IN ('auto_block', 'llm_review', 'record')",
    )
    op.create_check_constraint(
        "ck_security_events_analysis_status",
        "security_events",
        "analysis_status IS NULL OR analysis_status IN "
        "('not_required', 'queued', 'processing', 'completed', 'failed', 'skipped')",
    )
    op.create_index(
        "ix_security_events_decision_route",
        "security_events",
        ["decision_route"],
        unique=False,
    )
    op.create_index(
        "ix_security_events_analysis_status",
        "security_events",
        ["analysis_status"],
        unique=False,
    )

    op.create_table(
        "analysis_requests",
        sa.Column("analysis_id", sa.Uuid(), nullable=False),
        sa.Column("event_id", sa.String(length=128), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default="queued",
            nullable=False,
        ),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("request_payload", JSONType, nullable=True),
        sa.Column("response", JSONType, nullable=True),
        sa.Column("model", sa.String(length=64), nullable=True),
        sa.Column("prompt_version", sa.String(length=32), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'processing', 'completed', 'failed', 'skipped')",
            name="ck_analysis_requests_status",
        ),
        sa.PrimaryKeyConstraint("analysis_id"),
        sa.UniqueConstraint("event_id", name="uq_analysis_requests_event_id"),
    )
    op.create_index(
        "ix_analysis_requests_event_id",
        "analysis_requests",
        ["event_id"],
        unique=False,
    )
    op.create_index(
        "ix_analysis_requests_source",
        "analysis_requests",
        ["source"],
        unique=False,
    )
    op.create_index(
        "ix_analysis_requests_status",
        "analysis_requests",
        ["status"],
        unique=False,
    )
    op.create_index(
        "ix_analysis_requests_created_at",
        "analysis_requests",
        ["created_at"],
        unique=False,
    )
    op.create_index(
        "ix_analysis_requests_status_created_at",
        "analysis_requests",
        ["status", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("analysis_requests")
    op.drop_index("ix_security_events_analysis_status", table_name="security_events")
    op.drop_index("ix_security_events_decision_route", table_name="security_events")
    op.drop_constraint(
        "ck_security_events_analysis_status", "security_events", type_="check"
    )
    op.drop_constraint("ck_security_events_decision_route", "security_events", type_="check")
    op.drop_constraint("ck_security_events_confidence", "security_events", type_="check")
    op.drop_column("security_events", "analysis_status")
    op.drop_column("security_events", "decision_route")
    op.drop_column("security_events", "confidence")
