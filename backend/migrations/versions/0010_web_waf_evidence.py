"""Store Coraza audit evidence separately from application observations."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ARRAY

revision = "0010_web_waf_evidence"
down_revision = "0009_web_evaluation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "web_waf_transactions",
        sa.Column("service_id", sa.String(64), primary_key=True),
        sa.Column("coraza_transaction_id", sa.String(64), primary_key=True),
        sa.Column("request_id", sa.Uuid()),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), server_default=sa.func.clock_timestamp(), nullable=False),
        sa.Column("interrupted", sa.Boolean(), nullable=False),
        sa.Column("complete", sa.Boolean(), nullable=False),
        sa.Column("rule_ids", ARRAY(sa.Integer()), nullable=False),
        sa.UniqueConstraint("service_id", "request_id", name="uq_web_waf_service_request"),
    )


def downgrade() -> None:
    op.drop_table("web_waf_transactions")
