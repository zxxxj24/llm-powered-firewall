"""Fixed PostgreSQL aggregation for one verified service session."""

from datetime import datetime

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.models.service_control import ServiceObservation
from backend.schemas.web_review import WebSummary

ROW_BUDGET = 5000
SESSION_SUMMARY = text("""
    WITH recent AS MATERIALIZED (
        SELECT status_code, path_key
        FROM service_observations
        WHERE service_id = :service_id AND session_id = :session_id
          AND handled_at > :cutoff AND handled_at <= :anchor_at
          AND ingested_at <= :snapshot_at
        ORDER BY handled_at DESC, observation_id
        LIMIT :scan_limit
    )
    SELECT count(*) AS observed_count,
           count(*) FILTER (WHERE status_code = 404) AS not_found_count,
           count(DISTINCT path_key) FILTER (WHERE status_code = 404) AS distinct_not_found_paths,
           count(*) FILTER (WHERE status_code BETWEEN 200 AND 299) AS success_count
    FROM recent
""")


def summarize(
    db: Session, anchor: ServiceObservation, cutoff: datetime, snapshot_at: datetime
) -> WebSummary:
    db.execute(text("SET LOCAL statement_timeout = '250ms'"))
    row = db.execute(SESSION_SUMMARY, {
        "service_id": anchor.service_id,
        "session_id": anchor.session_id,
        "cutoff": cutoff,
        "anchor_at": anchor.handled_at,
        "snapshot_at": snapshot_at,
        "scan_limit": ROW_BUDGET + 1,
    }).mappings().one()
    return WebSummary(**row, truncated=row["observed_count"] > ROW_BUDGET)
