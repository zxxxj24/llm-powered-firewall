"""separate native engine identifiers from the legacy flow_id column

Revision ID: 0005_native_identifiers
Revises: 0004_confidence_routing
Create Date: 2026-11-16

Zeek UID and Coraza transaction IDs were historically stored in ``flow_id``.
New columns make the semantics explicit.  ``flow_id`` stays for old clients and
is backfilled only in the engine-specific column, never reinterpreted across
engines.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_native_identifiers"
down_revision: str | None = "0004_confidence_routing"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "security_events", sa.Column("suricata_flow_id", sa.String(length=64), nullable=True)
    )
    op.add_column("security_events", sa.Column("zeek_uid", sa.String(length=64), nullable=True))
    op.add_column(
        "security_events",
        sa.Column("coraza_transaction_id", sa.String(length=64), nullable=True),
    )
    op.create_index(
        "ix_security_events_suricata_flow_id",
        "security_events",
        ["suricata_flow_id"],
        unique=False,
    )
    op.create_index(
        "ix_security_events_zeek_uid",
        "security_events",
        ["zeek_uid"],
        unique=False,
    )
    op.create_index(
        "ix_security_events_coraza_transaction_id",
        "security_events",
        ["coraza_transaction_id"],
        unique=False,
    )
    op.create_index("ix_security_events_src_port", "security_events", ["src_port"], unique=False)
    op.create_index("ix_security_events_dst_ip", "security_events", ["dst_ip"], unique=False)
    op.create_index(
        "ix_security_events_dst_ip_event_time",
        "security_events",
        ["dst_ip", "event_time"],
        unique=False,
    )
    op.create_index("ix_security_events_dst_port", "security_events", ["dst_port"], unique=False)
    op.create_index("ix_security_events_protocol", "security_events", ["protocol"], unique=False)

    # Historical rows used the generic column for all three engines.  Backfill
    # only the field belonging to that row's source, preserving old flow_id.
    op.execute(
        "UPDATE security_events SET suricata_flow_id = flow_id "
        "WHERE source = 'suricata' AND flow_id IS NOT NULL"
    )
    op.execute(
        "UPDATE security_events SET zeek_uid = flow_id "
        "WHERE source = 'zeek' AND flow_id IS NOT NULL"
    )
    op.execute(
        "UPDATE security_events SET coraza_transaction_id = flow_id "
        "WHERE source = 'coraza' AND flow_id IS NOT NULL"
    )


def downgrade() -> None:
    op.drop_index("ix_security_events_protocol", table_name="security_events")
    op.drop_index("ix_security_events_dst_port", table_name="security_events")
    op.drop_index("ix_security_events_dst_ip_event_time", table_name="security_events")
    op.drop_index("ix_security_events_dst_ip", table_name="security_events")
    op.drop_index("ix_security_events_src_port", table_name="security_events")
    op.drop_index("ix_security_events_coraza_transaction_id", table_name="security_events")
    op.drop_index("ix_security_events_zeek_uid", table_name="security_events")
    op.drop_index("ix_security_events_suricata_flow_id", table_name="security_events")
    op.drop_column("security_events", "coraza_transaction_id")
    op.drop_column("security_events", "zeek_uid")
    op.drop_column("security_events", "suricata_flow_id")
