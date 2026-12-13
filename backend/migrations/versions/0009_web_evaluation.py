"""Record inference usage and the Web control timeline."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0009_web_evaluation"
down_revision = "0008_web_review"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("analysis_requests", sa.Column("started_at", sa.DateTime(timezone=True)))
    op.add_column("analysis_requests", sa.Column("decided_at", sa.DateTime(timezone=True)))
    op.add_column("analysis_requests", sa.Column("inference", JSONB()))
    op.add_column("service_controls", sa.Column("restored_at", sa.DateTime(timezone=True)))
    op.add_column("service_controls", sa.Column("restored_request_id", sa.Uuid()))


def downgrade() -> None:
    for name in ("restored_request_id", "restored_at"):
        op.drop_column("service_controls", name)
    for name in ("inference", "decided_at", "started_at"):
        op.drop_column("analysis_requests", name)
