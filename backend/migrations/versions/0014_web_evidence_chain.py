"""Freeze platform-only references and record independent ingress receipts."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0014_web_evidence_chain"
down_revision = "0013_protected_service_routes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "web_ingress_receipts",
        sa.Column("service_id", sa.String(64), primary_key=True),
        sa.Column("request_id", sa.Uuid(), primary_key=True),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("returned_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status_code BETWEEN 100 AND 599", name="ck_web_ingress_status"),
    )
    op.create_index("ix_service_observations_request", "service_observations", ["service_id", "request_id"])
    op.add_column("analysis_requests", sa.Column("evidence_snapshot", JSONB()))
    op.add_column("service_controls", sa.Column("approval_evidence", JSONB()))
    op.add_column("service_controls", sa.Column("comparison_observation_id", sa.Uuid()))
    op.add_column("service_controls", sa.Column("comparison_registered_at", sa.DateTime(timezone=True)))
    op.create_foreign_key(
        "fk_service_controls_comparison", "service_controls", "service_observations",
        ["comparison_observation_id"], ["observation_id"],
    )


def downgrade() -> None:
    op.drop_constraint("fk_service_controls_comparison", "service_controls", type_="foreignkey")
    for column in ("comparison_registered_at", "comparison_observation_id", "approval_evidence"):
        op.drop_column("service_controls", column)
    op.drop_column("analysis_requests", "evidence_snapshot")
    op.drop_index("ix_service_observations_request", table_name="service_observations")
    op.drop_table("web_ingress_receipts")
