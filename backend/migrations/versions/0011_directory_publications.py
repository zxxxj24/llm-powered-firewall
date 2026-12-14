"""Persist the links emitted by a trusted application directory response."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import ARRAY

revision = "0011_directory_publications"
down_revision = "0010_web_waf_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "service_directory_publications",
        sa.Column("service_id", sa.String(64), primary_key=True),
        sa.Column("request_id", sa.Uuid(), primary_key=True),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("directory_version", sa.String(64), nullable=False),
        sa.Column("served_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), server_default=sa.func.clock_timestamp(), nullable=False),
        sa.Column("path_keys", ARRAY(sa.String(64)), nullable=False),
    )
    op.create_index(
        "ix_directory_publications_window", "service_directory_publications",
        ["service_id", "session_id", "served_at"],
    )


def downgrade() -> None:
    op.drop_table("service_directory_publications")
