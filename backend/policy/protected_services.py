"""Bounded service and route aggregates, evaluated outside request forwarding."""

from datetime import datetime, timedelta
from hashlib import sha256

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from backend.llm.web_context import field_evidence
from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.policy.web_alerts import REVIEW_BUDGET
from backend.schemas.protected_services import ProtectedRouteRead, ProtectedServiceRead
from backend.schemas.web_review import CONTRACT, RouteDeviationSummary

WINDOW = timedelta(seconds=60)
HALF = WINDOW / 2
BASELINE = timedelta(minutes=14)
ROW_BUDGET = 20_000
MAX_ROUTES = 64
MAX_REVIEW_BATCH = 12

ROUTE_CTES = """
    WITH sampled AS MATERIALIZED (
        SELECT observation_id, request_id, route_group, session_id, status_code, handled_at
        FROM service_observations
        WHERE service_id = :service_id AND route_group IS NOT NULL
          AND handled_at > :history_start AND handled_at <= :now
        ORDER BY handled_at DESC, observation_id
        LIMIT :scan_limit
    ), observations AS MATERIALIZED (
        SELECT DISTINCT ON (request_id) * FROM sampled ORDER BY request_id, handled_at DESC, observation_id
    ), live AS MATERIALIZED (
        SELECT * FROM observations WHERE handled_at > :live_start
    ), historical_rates AS (
        SELECT route_group, session_id, count(*) AS requests
        FROM observations
        WHERE handled_at <= :live_start AND session_id IS NOT NULL AND status_code BETWEEN 200 AND 399
        GROUP BY route_group, session_id, date_bin('30 seconds', handled_at, TIMESTAMPTZ '2000-01-01')
    ), healthy_peers AS (
        SELECT DISTINCT route_group, session_id FROM historical_rates
    ), baselines AS (
        SELECT route_group, count(DISTINCT session_id) AS peer_count,
               percentile_disc(0.95) WITHIN GROUP (ORDER BY requests) AS p95
        FROM historical_rates GROUP BY route_group
    ), incidents AS (
        SELECT live.route_group, count(DISTINCT live.session_id) AS affected
        FROM live JOIN healthy_peers USING (route_group, session_id)
        WHERE status_code BETWEEN 500 AND 599 GROUP BY live.route_group
    ), deviations AS MATERIALIZED (
        SELECT live.route_group, live.session_id,
               (array_agg(observation_id ORDER BY handled_at DESC, observation_id))[1] AS anchor_id,
               count(*) FILTER (WHERE handled_at <= :midpoint) AS first_half,
               count(*) FILTER (WHERE handled_at > :midpoint) AS second_half,
               count(*) FILTER (WHERE status_code BETWEEN 400 AND 499) AS client_error_count,
               (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE handled_at <= :midpoint))[1:12] AS first_ids,
               (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE handled_at > :midpoint))[1:12] AS second_ids,
               (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE status_code BETWEEN 400 AND 499))[1:12] AS error_ids,
               max(peer_count) AS peer_count, max(p95) AS baseline_p95
        FROM live JOIN baselines USING (route_group) LEFT JOIN incidents USING (route_group)
        WHERE live.session_id IS NOT NULL AND status_code < 500 AND status_code <> 429
          AND peer_count >= 3 AND coalesce(affected, 0) < 3
        GROUP BY live.route_group, live.session_id
        HAVING least(count(*) FILTER (WHERE handled_at <= :midpoint),
                     count(*) FILTER (WHERE handled_at > :midpoint)) >= greatest(4, 2 * max(p95))
    )
"""

PROFILES = text(ROUTE_CTES + """
    , status_totals AS (
        SELECT route_group, status_code, count(*) AS responses FROM live GROUP BY route_group, status_code
    ), statuses AS (
        SELECT route_group, jsonb_object_agg(status_code, responses) AS status_counts
        FROM status_totals GROUP BY route_group
    ), coverage AS (
        SELECT route_group, count(*) AS requests,
               count(*) FILTER (WHERE live.session_id IS NOT NULL) AS trusted_session_requests,
               count(*) FILTER (WHERE audit.complete) AS waf_complete_requests
        FROM live LEFT JOIN web_waf_transactions audit
          ON audit.service_id = :service_id AND audit.request_id = live.request_id
        GROUP BY route_group
    )
    SELECT coverage.*, statuses.status_counts, coalesce(peer_count, 0) AS baseline_peer_sessions,
           CASE WHEN peer_count >= 3 THEN p95 END AS baseline_p95_per_half,
           coalesce(affected, 0) AS affected_previously_healthy_sessions,
           coalesce(affected, 0) >= 3 AS investigate_service_fault,
           (SELECT count(*) FROM deviations d WHERE d.route_group = coverage.route_group) AS deviating_sessions,
           (SELECT count(*) FROM sampled) >= :scan_limit AS sample_truncated
    FROM coverage JOIN statuses USING (route_group)
    LEFT JOIN baselines USING (route_group) LEFT JOIN incidents USING (route_group)
    ORDER BY coverage.requests DESC, coverage.route_group LIMIT :route_limit
""")

CANDIDATES = text(ROUTE_CTES + """
    SELECT deviations.*, ARRAY(
        SELECT o.request_id FROM observations o
        WHERE o.route_group = deviations.route_group AND o.handled_at <= :live_start
          AND o.session_id IS NOT NULL AND o.status_code BETWEEN 200 AND 399
        ORDER BY o.handled_at DESC, o.request_id LIMIT 12
    ) AS baseline_ids
    FROM deviations
    WHERE (SELECT count(*) FROM sampled) < :scan_limit
      AND NOT EXISTS (
          SELECT 1
          FROM analysis_requests AS jobs JOIN service_observations AS anchor
            ON anchor.observation_id = jobs.anchor_observation_id
          WHERE jobs.created_at > :live_start AND starts_with(jobs.event_id, 'web:route-deviation:')
            AND anchor.service_id = :service_id AND anchor.route_group = deviations.route_group
            AND anchor.session_id = deviations.session_id
      )
    ORDER BY second_half DESC, route_group, session_id LIMIT :batch_limit
""")


def _parameters(service_id: str, now: datetime) -> dict:
    return {
        "service_id": service_id, "now": now, "live_start": now - WINDOW,
        "midpoint": now - HALF, "history_start": now - WINDOW - BASELINE,
        "scan_limit": ROW_BUDGET + 1, "route_limit": MAX_ROUTES + 1, "batch_limit": MAX_REVIEW_BATCH,
    }


def _profile_rows(db: Session, params: dict) -> tuple[list[ProtectedRouteRead], bool, bool]:
    rows = [dict(row) for row in db.execute(PROFILES, params).mappings()]
    sample_truncated = bool(rows and rows[0]["sample_truncated"])
    for row in rows:
        row.pop("sample_truncated")
        if sample_truncated:
            row["investigate_service_fault"] = False
            row["deviating_sessions"] = 0
    return [ProtectedRouteRead(**row) for row in rows[:MAX_ROUTES]], sample_truncated, len(rows) > MAX_ROUTES


def read_service_profile(db: Session, service_id: str) -> ProtectedServiceRead:
    db.execute(text("SET LOCAL statement_timeout = '600ms'"))
    now = db.scalar(select(func.clock_timestamp()))
    routes, sample_truncated, list_truncated = _profile_rows(db, _parameters(service_id, now))
    return ProtectedServiceRead(
        service_id=service_id, observed_at=now, window_seconds=int(WINDOW.total_seconds()),
        baseline_seconds=int(BASELINE.total_seconds()), truncated=sample_truncated or list_truncated, routes=routes,
    )


def _record_event(
    db: Session, key: str, scope_key: str, now: datetime, event_type: str,
    route_group: str, service_id: str, summary: dict,
) -> str | None:
    event_id = f"web:{key}:{sha256(scope_key.encode()).hexdigest()}:{int(now.timestamp()) // 60}"
    recent = db.scalar(select(SecurityEvent.id).where(
        SecurityEvent.event_id.startswith(event_id.rsplit(":", 1)[0] + ":"),
        SecurityEvent.event_time > now - WINDOW,
    ).limit(1))
    if recent is not None:
        return None
    review = key == "route-deviation"
    return db.scalar(insert(SecurityEvent).values(
        event_id=event_id, event_time=now, source="web_service", event_type=event_type,
        protocol="HTTP", severity=3, label="unknown", action="alert", decision_route="llm_review" if review else "record",
        analysis_status="queued" if review else "not_required",
        normalized_data={"service_id": service_id, "route_group": route_group, **summary},
    ).on_conflict_do_nothing(index_elements=[SecurityEvent.event_id]).returning(SecurityEvent.event_id))


def scan_protected_routes(db: Session, service_id: str) -> None:
    with db.begin():
        db.execute(text("SET LOCAL statement_timeout = '600ms'"))
        locked = db.scalar(text("SELECT pg_try_advisory_xact_lock(hashtextextended(:key, 0))"),
                           {"key": f"protected-routes:{service_id}"})
        if not locked:
            return
        now = db.scalar(select(func.clock_timestamp()))
        params = _parameters(service_id, now)
        routes, sample_truncated, _ = _profile_rows(db, params)
        if sample_truncated:
            return
        for route in routes:
            if route.investigate_service_fault:
                _record_event(
                    db, "route-fault", f"{service_id}:{route.route_group}", now, "service_route_fault",
                    route.route_group, service_id,
                    {"scope": "service", "affected_sessions": route.affected_previously_healthy_sessions},
                )
        for row in db.execute(CANDIDATES, params).mappings():
            summary = RouteDeviationSummary(
                first_half_requests=row["first_half"], second_half_requests=row["second_half"],
                baseline_p95_per_half=row["baseline_p95"], baseline_peer_sessions=row["peer_count"],
                client_error_count=row["client_error_count"],
            )
            event_id = _record_event(
                db, "route-deviation", f"{service_id}:{row['route_group']}:{row['session_id']}",
                now, "route_session_deviation", row["route_group"], service_id,
                {"scope": "session", "signal": summary.signal, "review_mode": "shadow"},
            )
            if event_id is not None:
                baseline = field_evidence("route_baseline", row["baseline_ids"])
                db.add(AnalysisRequest(
                    event_id=event_id, source="web_service", status="queued", contract_version=CONTRACT,
                    anchor_observation_id=row["anchor_id"], created_at=now, updated_at=now,
                    deadline_at=now + REVIEW_BUDGET, summary_at=now,
                    request_payload=summary.model_dump(), summary_hash=summary.digest(),
                    evidence_snapshot={
                        "first_half_requests": field_evidence("application", row["first_ids"]),
                        "second_half_requests": field_evidence("application", row["second_ids"]),
                        "client_error_count": field_evidence("application", row["error_ids"] or []),
                        "baseline_p95_per_half": baseline, "baseline_peer_sessions": baseline,
                    },
                ))
