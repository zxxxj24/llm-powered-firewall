"""Preserve an operator-only HTTP request excerpt and the ingress response size."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0016_web_http_message_evidence"
down_revision = "0015_web_operator_request_target"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("web_waf_transactions", sa.Column("request_excerpt", JSONB(none_as_null=True)))
    op.add_column("web_ingress_receipts", sa.Column("response_bytes", sa.Integer()))


def downgrade() -> None:
    op.drop_column("web_ingress_receipts", "response_bytes")
    op.drop_column("web_waf_transactions", "request_excerpt")
