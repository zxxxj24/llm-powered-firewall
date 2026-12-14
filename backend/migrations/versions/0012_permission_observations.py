"""Persist authorization decisions reported by the application."""

import sqlalchemy as sa
from alembic import op

revision = "0012_permission_observations"
down_revision = "0011_directory_publications"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("service_observations", sa.Column("permission_decision", sa.String(16)))
    op.create_check_constraint(
        "ck_service_observation_permission", "service_observations",
        "permission_decision IS NULL OR (session_id IS NOT NULL AND path_key IS NOT NULL AND "
        "((permission_decision = 'allowed' AND status_code = 200) OR "
        "(permission_decision IN ('denied', 'expired_share', 'revoked_grant') AND status_code = 403)))",
    )


def downgrade() -> None:
    op.drop_constraint("ck_service_observation_permission", "service_observations")
    op.drop_column("service_observations", "permission_decision")
