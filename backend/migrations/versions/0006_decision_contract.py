"""policy state machine and separated event/LLM confidence

Revision ID: 0006_decision_contract
Revises: 0005_native_identifiers
Create Date: 2026-11-17

Step 1 of the LLM plan.  Two changes, both contract-level:

1. ``policies.state`` now models the full dynamic-policy machine
   ``proposed -> pending -> validated -> approved -> active -> expired/revoked``.
   Only ``approved`` may be consumed by an executor.  Existing rows are *not*
   promoted: a stored ``pending`` stays ``pending`` and must be re-validated,
   because nothing proves it would pass the new checks.

2. ``event_confidence`` and ``llm_confidence`` become separate columns.  The old
   ``security_events.confidence`` stays as a legacy compatibility column and is
   backfilled into ``event_confidence``; the two are never written into each
   other.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_decision_contract"
down_revision: str | None = "0005_native_identifiers"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD_STATES = "'pending', 'active', 'expired', 'revoked', 'revoke_requested', 'failed'"
NEW_STATES = (
    "'proposed', 'pending', 'validated', 'approved', 'active', "
    "'expired', 'revoked', 'revoke_requested', 'failed'"
)


def upgrade() -> None:
    # --- 1. dynamic policy state machine -------------------------------------
    op.drop_constraint("ck_policies_state", "policies", type_="check")
    op.create_check_constraint("ck_policies_state", "policies", f"state IN ({NEW_STATES})")

    # --- 2a. event confidence on the event itself ----------------------------
    op.add_column(
        "security_events", sa.Column("event_confidence", sa.Float(), nullable=True)
    )
    op.execute(
        "UPDATE security_events SET event_confidence = confidence "
        "WHERE confidence IS NOT NULL"
    )
    op.create_check_constraint(
        "ck_security_events_event_confidence",
        "security_events",
        "event_confidence IS NULL OR (event_confidence >= 0 AND event_confidence <= 1)",
    )
    op.create_index(
        "ix_security_events_event_confidence",
        "security_events",
        ["event_confidence"],
        unique=False,
    )

    # --- 2b. frozen event confidence and the LLM verdict, kept apart ---------
    op.add_column(
        "analysis_requests", sa.Column("event_confidence", sa.Float(), nullable=True)
    )
    op.add_column(
        "analysis_requests", sa.Column("llm_confidence", sa.Float(), nullable=True)
    )
    op.add_column(
        "analysis_requests", sa.Column("llm_verdict", sa.String(length=16), nullable=True)
    )
    op.execute(
        "UPDATE analysis_requests SET event_confidence = confidence "
        "WHERE confidence IS NOT NULL"
    )
    op.create_check_constraint(
        "ck_analysis_requests_event_confidence",
        "analysis_requests",
        "event_confidence IS NULL OR (event_confidence >= 0 AND event_confidence <= 1)",
    )
    op.create_check_constraint(
        "ck_analysis_requests_llm_confidence",
        "analysis_requests",
        "llm_confidence IS NULL OR (llm_confidence >= 0 AND llm_confidence <= 1)",
    )
    op.create_check_constraint(
        "ck_analysis_requests_llm_verdict",
        "analysis_requests",
        "llm_verdict IS NULL OR "
        "llm_verdict IN ('benign', 'suspicious', 'malicious', 'unknown')",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_analysis_requests_llm_verdict", "analysis_requests", type_="check"
    )
    op.drop_constraint(
        "ck_analysis_requests_llm_confidence", "analysis_requests", type_="check"
    )
    op.drop_constraint(
        "ck_analysis_requests_event_confidence", "analysis_requests", type_="check"
    )
    op.drop_column("analysis_requests", "llm_verdict")
    op.drop_column("analysis_requests", "llm_confidence")
    op.drop_column("analysis_requests", "event_confidence")

    op.drop_index("ix_security_events_event_confidence", table_name="security_events")
    op.drop_constraint(
        "ck_security_events_event_confidence", "security_events", type_="check"
    )
    op.drop_column("security_events", "event_confidence")

    op.drop_constraint("ck_policies_state", "policies", type_="check")
    op.create_check_constraint("ck_policies_state", "policies", f"state IN ({OLD_STATES})")
