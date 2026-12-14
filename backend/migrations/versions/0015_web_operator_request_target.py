"""Store optional, lab-only request targets for operator evidence."""

import sqlalchemy as sa
from alembic import op

revision = "0015_web_operator_request_target"
down_revision = "0014_web_evidence_chain"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("web_waf_transactions", sa.Column("request_method", sa.String(8)))
    op.add_column("web_waf_transactions", sa.Column("request_path", sa.String(96)))


def downgrade() -> None:
    op.drop_column("web_waf_transactions", "request_path")
    op.drop_column("web_waf_transactions", "request_method")
