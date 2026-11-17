"""add realtime provenance, policy centre and enforcement audit

Revision ID: 0003_realtime_gateway
Revises: 0002_detection_tasks
Create Date: 2026-11-16

Phase 3 keeps the phase-2 offline tables intact.  It adds optional provenance
columns for realtime events plus explicit policy and enforcement records so a
block decision can never be confused with the actual packet-level verdict.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_realtime_gateway"
down_revision: str | None = "0002_detection_tasks"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "policies",
        sa.Column("policy_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("state", sa.String(length=24), server_default="pending", nullable=False),
        sa.Column("selector", JSONType, nullable=False),
        sa.Column("ttl_seconds", sa.Integer(), server_default="300", nullable=False),
        sa.Column("priority", sa.Integer(), server_default="100", nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("created_by", sa.String(length=64), server_default="system", nullable=False),
        sa.Column("evidence_event_id", sa.String(length=128), nullable=True),
        sa.Column("dedupe_key", sa.String(length=160), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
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
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("action IN ('block', 'alert', 'allow')", name="ck_policies_action"),
        sa.CheckConstraint(
            "state IN ('pending', 'active', 'expired', 'revoked', 'revoke_requested', 'failed')",
            name="ck_policies_state",
        ),
        sa.CheckConstraint("ttl_seconds >= 1 AND ttl_seconds <= 86400", name="ck_policies_ttl"),
        sa.PrimaryKeyConstraint("policy_id"),
    )
    op.create_index("ix_policies_source", "policies", ["source"], unique=False)
    op.create_index("ix_policies_action", "policies", ["action"], unique=False)
    op.create_index("ix_policies_state", "policies", ["state"], unique=False)
    op.create_index("ix_policies_created_at", "policies", ["created_at"], unique=False)
    op.create_index("ix_policies_expires_at", "policies", ["expires_at"], unique=False)
    op.create_index("ix_policies_evidence_event_id", "policies", ["evidence_event_id"], unique=False)
    op.create_index("ix_policies_dedupe_key", "policies", ["dedupe_key"], unique=False)
    op.create_index("ix_policies_state_created_at", "policies", ["state", "created_at"], unique=False)
    op.create_index("ix_policies_source_created_at", "policies", ["source", "created_at"], unique=False)

    op.create_table(
        "policy_enforcements",
        sa.Column("enforcement_id", sa.Uuid(), nullable=False),
        sa.Column("policy_id", sa.Uuid(), nullable=False),
        sa.Column("executor", sa.String(length=32), nullable=False),
        sa.Column("target", sa.String(length=256), nullable=False),
        sa.Column("state", sa.String(length=24), server_default="pending", nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("applied_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("result", JSONType, nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "state IN ('pending', 'applied', 'failed', 'revoked', 'expired')",
            name="ck_policy_enforcements_state",
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["policies.policy_id"],
            name="fk_policy_enforcements_policy_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("enforcement_id"),
    )
    op.create_index(
        "ix_policy_enforcements_policy_id",
        "policy_enforcements",
        ["policy_id"],
        unique=False,
    )
    op.create_index(
        "ix_policy_enforcements_state",
        "policy_enforcements",
        ["state"],
        unique=False,
    )
    op.create_index(
        "ix_policy_enforcements_policy_state",
        "policy_enforcements",
        ["policy_id", "state"],
        unique=False,
    )

    op.add_column("security_events", sa.Column("collector", sa.String(length=32), nullable=True))
    op.add_column("security_events", sa.Column("ingest_time", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "security_events", sa.Column("ingress_interface", sa.String(length=64), nullable=True)
    )
    op.add_column(
        "security_events", sa.Column("traffic_direction", sa.String(length=32), nullable=True)
    )
    op.add_column("security_events", sa.Column("action", sa.String(length=16), nullable=True))
    op.add_column("security_events", sa.Column("verdict", sa.String(length=16), nullable=True))
    op.add_column("security_events", sa.Column("flow_id", sa.String(length=64), nullable=True))
    op.add_column("security_events", sa.Column("raw_ref", sa.String(length=512), nullable=True))
    op.add_column("security_events", sa.Column("policy_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_security_events_policy_id",
        "security_events",
        "policies",
        ["policy_id"],
        ["policy_id"],
        ondelete="SET NULL",
    )
    op.create_check_constraint(
        "ck_security_events_action",
        "security_events",
        "action IS NULL OR action IN ('alert', 'allow', 'block', 'reject', 'observe')",
    )
    op.create_check_constraint(
        "ck_security_events_verdict",
        "security_events",
        "verdict IS NULL OR verdict IN ('accepted', 'dropped', 'rejected', 'unknown')",
    )
    for name, columns in (
        ("ix_security_events_collector", ["collector"]),
        ("ix_security_events_ingress_interface", ["ingress_interface"]),
        ("ix_security_events_traffic_direction", ["traffic_direction"]),
        ("ix_security_events_action", ["action"]),
        ("ix_security_events_flow_id", ["flow_id"]),
        ("ix_security_events_policy_id", ["policy_id"]),
    ):
        op.create_index(name, "security_events", columns, unique=False)


def downgrade() -> None:
    for name in (
        "ix_security_events_policy_id",
        "ix_security_events_flow_id",
        "ix_security_events_action",
        "ix_security_events_traffic_direction",
        "ix_security_events_ingress_interface",
        "ix_security_events_collector",
    ):
        op.drop_index(name, table_name="security_events")
    op.drop_constraint("ck_security_events_verdict", "security_events", type_="check")
    op.drop_constraint("ck_security_events_action", "security_events", type_="check")
    op.drop_constraint("fk_security_events_policy_id", "security_events", type_="foreignkey")
    for name in (
        "policy_id",
        "raw_ref",
        "flow_id",
        "verdict",
        "action",
        "traffic_direction",
        "ingress_interface",
        "ingest_time",
        "collector",
    ):
        op.drop_column("security_events", name)
    op.drop_table("policy_enforcements")
    op.drop_table("policies")
