"""Classify existing Web WAF rejections by their recorded CRS rule families."""

from alembic import op

revision = "0018_web_attack_classification"
down_revision = "0017_web_missing_resource_state"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        UPDATE security_events AS event
        SET attack_type = (
            SELECT CASE
                WHEN bool_or(rule_id LIKE '942%') THEN 'sql_injection'
                WHEN bool_or(rule_id LIKE '941%') THEN 'xss'
                WHEN bool_or(rule_id LIKE '932%') THEN 'command_injection'
                WHEN bool_or(rule_id LIKE '930%') THEN 'path_traversal'
                WHEN bool_or(rule_id LIKE '913%') THEN 'info_probe'
                WHEN count(*) > 0 THEN 'waf_rule_match'
            END
            FROM jsonb_array_elements_text(CASE
                WHEN jsonb_typeof(event.normalized_data->'rule_ids') = 'array'
                THEN event.normalized_data->'rule_ids' ELSE '[]'::jsonb END
            ) AS rules(rule_id)
            WHERE rule_id <> '949110'
        )
        WHERE event.collector = 'web_waf' AND event.attack_type IS NULL
    """)


def downgrade() -> None:
    # The existing attack_type column remains compatible with earlier versions.
    pass
