"""create security_events

Revision ID: 0001_security_events
Revises:
Create Date: 2026-11-15

Phase-1 schema: one unified security-event table.  JSON/JSONB columns are
reserved for collector payloads and future normalisation output.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_security_events"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "security_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("event_id", sa.String(length=128), nullable=False),
        sa.Column("event_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("protocol", sa.String(length=32), nullable=True),
        sa.Column("src_ip", sa.String(length=45), nullable=True),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dst_ip", sa.String(length=45), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("direction", sa.String(length=16), nullable=True),
        sa.Column("severity", sa.SmallInteger(), nullable=False),
        sa.Column("label", sa.String(length=16), nullable=False),
        sa.Column("attack_type", sa.String(length=64), nullable=True),
        sa.Column("raw_data", JSONType, nullable=True),
        sa.Column("normalized_data", JSONType, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "severity >= 0 AND severity <= 10",
            name="ck_security_events_severity_range",
        ),
        sa.CheckConstraint(
            "label IN ('normal', 'attack', 'unknown')",
            name="ck_security_events_label",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_security_events_event_id", "security_events", ["event_id"], unique=True)
    op.create_index("ix_security_events_event_time", "security_events", ["event_time"], unique=False)
    op.create_index("ix_security_events_source", "security_events", ["source"], unique=False)
    op.create_index("ix_security_events_event_type", "security_events", ["event_type"], unique=False)
    op.create_index("ix_security_events_src_ip", "security_events", ["src_ip"], unique=False)
    op.create_index("ix_security_events_severity", "security_events", ["severity"], unique=False)
    op.create_index("ix_security_events_label", "security_events", ["label"], unique=False)
    op.create_index("ix_security_events_attack_type", "security_events", ["attack_type"], unique=False)
    op.create_index(
        "ix_security_events_label_event_time",
        "security_events",
        ["label", "event_time"],
        unique=False,
    )
    op.create_index(
        "ix_security_events_src_ip_event_time",
        "security_events",
        ["src_ip", "event_time"],
        unique=False,
    )
    op.create_index(
        "ix_security_events_source_event_time",
        "security_events",
        ["source", "event_time"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("security_events")
