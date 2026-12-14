"""Attach trusted application route groups to observations."""

import sqlalchemy as sa
from alembic import op

revision = "0013_protected_service_routes"
down_revision = "0012_permission_observations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("service_observations", sa.Column("route_group", sa.String(64)))
    op.add_column("service_observations", sa.Column("profile_only", sa.Boolean(), server_default=sa.false(), nullable=False))
    op.create_check_constraint(
        "ck_service_observation_profile", "service_observations",
        "NOT profile_only OR (route_group IS NOT NULL AND permission_decision IS NULL)",
    )
    op.create_index(
        "ix_service_observations_routes", "service_observations", ["service_id", "handled_at"],
        postgresql_where=sa.text("route_group IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_service_observations_routes", table_name="service_observations")
    op.drop_constraint("ck_service_observation_profile", "service_observations")
    op.drop_column("service_observations", "profile_only")
    op.drop_column("service_observations", "route_group")
