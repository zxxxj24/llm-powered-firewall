"""Add versioned service review, nullable attribution and execution evidence."""

import sqlalchemy as sa
from alembic import op

revision = "0008_web_review"
down_revision = "0007_service_controls"
branch_labels = None
depends_on = None

JOB_COLUMNS = (
    sa.Column("contract_version", sa.String(16)),
    sa.Column("anchor_observation_id", sa.Uuid()),
    sa.Column("deadline_at", sa.DateTime(timezone=True)),
    sa.Column("claim_token", sa.Uuid()),
    sa.Column("lease_until", sa.DateTime(timezone=True)),
    sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
    sa.Column("summary_at", sa.DateTime(timezone=True)),
    sa.Column("summary_hash", sa.String(64)),
    sa.Column("decision_action", sa.String(16)),
    sa.Column("failure_reason", sa.String(40)),
)


def upgrade() -> None:
    op.alter_column("service_observations", "session_id", nullable=True)
    op.add_column("service_observations", sa.Column("status_code", sa.Integer(), nullable=False, server_default="200"))
    op.add_column("service_observations", sa.Column("path_key", sa.String(64)))
    op.add_column("service_observations", sa.Column("ingested_at", sa.DateTime(timezone=True)))
    op.alter_column("service_observations", "ingested_at", server_default=sa.func.now())
    for column in JOB_COLUMNS:
        op.add_column("analysis_requests", column)
    op.create_foreign_key(
        "fk_analysis_anchor_observation", "analysis_requests", "service_observations",
        ["anchor_observation_id"], ["observation_id"],
    )
    op.create_index(
        "ix_analysis_requests_contract_status_created", "analysis_requests",
        ["contract_version", "status", "created_at"],
    )
    op.add_column("service_controls", sa.Column("review_id", sa.Uuid()))
    op.add_column("service_controls", sa.Column("first_limited_at", sa.DateTime(timezone=True)))
    op.add_column("service_controls", sa.Column("first_limited_request_id", sa.Uuid()))
    op.create_foreign_key("fk_control_review", "service_controls", "analysis_requests", ["review_id"], ["analysis_id"])
    op.create_unique_constraint("uq_control_review", "service_controls", ["review_id"])


def downgrade() -> None:
    op.drop_constraint("uq_control_review", "service_controls", type_="unique")
    op.drop_constraint("fk_control_review", "service_controls", type_="foreignkey")
    for name in ("first_limited_request_id", "first_limited_at", "review_id"):
        op.drop_column("service_controls", name)
    op.drop_index("ix_analysis_requests_contract_status_created", table_name="analysis_requests")
    op.drop_constraint("fk_analysis_anchor_observation", "analysis_requests", type_="foreignkey")
    for column in reversed(JOB_COLUMNS):
        op.drop_column("analysis_requests", column.name)
    op.execute("DELETE FROM service_observations WHERE session_id IS NULL")
    for name in ("ingested_at", "path_key", "status_code"):
        op.drop_column("service_observations", name)
    op.alter_column("service_observations", "session_id", nullable=False)
