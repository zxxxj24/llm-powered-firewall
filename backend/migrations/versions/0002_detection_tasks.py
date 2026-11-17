"""add detection tasks and event task reference

Revision ID: 0002_detection_tasks
Revises: 0001_security_events
Create Date: 2026-11-15

Phase 2 stores one row per engine run and links parsed unified events back to
the run. Raw engine output remains under data/raw/<engine>/<task_id>.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_detection_tasks"
down_revision: str | None = "0001_security_events"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "detection_tasks",
        sa.Column("task_id", sa.Uuid(), nullable=False),
        sa.Column("engine", sa.String(length=16), nullable=False),
        sa.Column("input_type", sa.String(length=16), nullable=False),
        sa.Column("input_reference", sa.String(length=512), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("engine_version", sa.String(length=64), nullable=True),
        sa.Column("raw_output_path", sa.String(length=512), nullable=False),
        sa.Column("parsed_event_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("alert_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("run_metadata", JSONType, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "engine IN ('suricata', 'zeek', 'coraza')",
            name="ck_detection_tasks_engine",
        ),
        sa.CheckConstraint(
            "input_type IN ('pcap', 'http')",
            name="ck_detection_tasks_input_type",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'running', 'succeeded', 'failed')",
            name="ck_detection_tasks_status",
        ),
        sa.PrimaryKeyConstraint("task_id"),
    )
    op.create_index("ix_detection_tasks_engine", "detection_tasks", ["engine"], unique=False)
    op.create_index("ix_detection_tasks_status", "detection_tasks", ["status"], unique=False)
    op.create_index("ix_detection_tasks_created_at", "detection_tasks", ["created_at"], unique=False)
    op.create_index(
        "ix_detection_tasks_engine_created_at",
        "detection_tasks",
        ["engine", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_detection_tasks_status_created_at",
        "detection_tasks",
        ["status", "created_at"],
        unique=False,
    )

    op.add_column(
        "security_events",
        sa.Column("detection_task_id", sa.Uuid(), nullable=True),
    )
    op.create_foreign_key(
        "fk_security_events_detection_task_id",
        "security_events",
        "detection_tasks",
        ["detection_task_id"],
        ["task_id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_security_events_detection_task_id",
        "security_events",
        ["detection_task_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_security_events_detection_task_id", table_name="security_events")
    op.drop_constraint(
        "fk_security_events_detection_task_id",
        "security_events",
        type_="foreignkey",
    )
    op.drop_column("security_events", "detection_task_id")
    op.drop_table("detection_tasks")
