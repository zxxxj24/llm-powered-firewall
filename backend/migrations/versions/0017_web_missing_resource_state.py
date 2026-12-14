"""Record application-owned resource state on 404 observations."""

import sqlalchemy as sa
from alembic import op

revision = "0017_web_missing_resource_state"
down_revision = "0016_web_http_message_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("service_observations", sa.Column("missing_resource_state", sa.String(12)))
    op.create_check_constraint(
        "ck_missing_resource_state", "service_observations",
        "missing_resource_state IS NULL OR (status_code = 404 AND path_key IS NOT NULL "
        "AND missing_resource_state IN ('retired', 'unlisted') AND NOT profile_only)",
    )


def downgrade() -> None:
    op.drop_constraint("ck_missing_resource_state", "service_observations", type_="check")
    op.drop_column("service_observations", "missing_resource_state")
