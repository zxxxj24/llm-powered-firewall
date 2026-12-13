"""Service observations and temporary HTTP controls."""

import sqlalchemy as sa
from alembic import op

revision = "0007_service_controls"
down_revision = "0006_decision_contract"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "service_observations",
        sa.Column("observation_id", sa.Uuid(), primary_key=True),
        sa.Column("service_id", sa.String(64), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("handled_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_service_observations_window", "service_observations", ["service_id", "session_id", "handled_at"]
    )
    op.create_table(
        "service_controls",
        sa.Column("control_id", sa.Uuid(), primary_key=True),
        sa.Column("service_id", sa.String(64), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column(
            "evidence_observation_id",
            sa.Uuid(),
            sa.ForeignKey("service_observations.observation_id"),
            nullable=False,
            unique=True,
        ),
        sa.Column("evidence_count", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("loaded_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "state IN ('approved', 'active', 'expired', 'revoked')", name="ck_service_controls_state"
        ),
        sa.CheckConstraint("expires_at > approved_at", name="ck_service_controls_expiry"),
    )
    op.create_index(
        "ix_service_controls_subject", "service_controls", ["service_id", "session_id", "approved_at"]
    )
    op.create_index(
        "uq_service_controls_open",
        "service_controls",
        ["service_id", "session_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('approved', 'active')"),
    )


def downgrade() -> None:
    op.drop_table("service_controls")
    op.drop_table("service_observations")
