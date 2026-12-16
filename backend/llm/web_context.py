"""Fixed PostgreSQL aggregation for one verified service session."""

from datetime import datetime

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.models.service_control import ServiceObservation
from backend.schemas.web_review import PermissionSummary, PermissionSummaryV2, WebBehaviorSummary, WebSummary

ROW_BUDGET = 5000
EVIDENCE_LIMIT = 12
PERMISSION_SOURCES = {
    "denied_ids": ("permission", ("permission_denial_count", "distinct_denied_resources")),
    "unexplained_ids": ("permission", ("distinct_unexplained_resources",)),
    "expired_ids": ("permission", ("expired_share_denial_count",)),
    "revoked_ids": ("permission", ("revoked_grant_denial_count",)),
    "allowed_ids": ("permission", ("permission_allowed_count",)),
}
SESSION_SOURCES = {
    "observed_ids": ("application", ("observed_count", "truncated")),
    "missing_ids": ("application", ("not_found_count", "distinct_not_found_paths")),
    "success_ids": ("application", ("success_count",)),
    "waf_none_ids": ("waf", ("waf_no_match_count",)),
    "waf_match_ids": ("waf", ("waf_matched_count", "waf_rule_ids")),
    "waf_unknown_ids": ("waf_at_snapshot", ("waf_unknown_count",)),
    "served_ids": ("directory", ("served_link_404_count",)),
    "unknown_link_ids": ("directory_at_snapshot", ("unknown_link_404_count",)),
}


def field_evidence(source: str, request_ids) -> dict:
    return {"source": source, "request_ids": list(dict.fromkeys(str(value) for value in request_ids))}


def detach_evidence(row: dict, definitions: dict) -> dict:
    evidence = {}
    for column, (source, fields) in definitions.items():
        reference = field_evidence(source, row.pop(column) or [])
        evidence.update((field, reference) for field in fields)
    return evidence


PERMISSION_SUMMARY = text("""
    WITH recent AS MATERIALIZED (
        SELECT request_id, path_key, permission_decision, handled_at
        FROM service_observations
        WHERE service_id = :service_id AND session_id = :session_id
          AND handled_at > :cutoff AND handled_at <= :anchor_at
          AND ingested_at <= :snapshot_at AND permission_decision IS NOT NULL
        ORDER BY handled_at DESC, observation_id
        LIMIT :scan_limit
    )
    SELECT count(*) AS scanned,
           count(*) FILTER (WHERE permission_decision <> 'allowed') AS permission_denial_count,
           count(DISTINCT path_key) FILTER (WHERE permission_decision <> 'allowed') AS distinct_denied_resources,
           count(DISTINCT path_key) FILTER (WHERE permission_decision = 'denied') AS distinct_unexplained_resources,
           count(*) FILTER (WHERE permission_decision = 'expired_share') AS expired_share_denial_count,
           count(*) FILTER (WHERE permission_decision = 'revoked_grant') AS revoked_grant_denial_count,
           count(*) FILTER (WHERE permission_decision = 'allowed') AS permission_allowed_count,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE permission_decision <> 'allowed'))[1:12] AS denied_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE permission_decision = 'denied'))[1:12] AS unexplained_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE permission_decision = 'expired_share'))[1:12] AS expired_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE permission_decision = 'revoked_grant'))[1:12] AS revoked_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE permission_decision = 'allowed'))[1:12] AS allowed_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id))[1:12] AS observed_ids
    FROM recent
""")
SESSION_SUMMARY = text("""
    WITH recent AS MATERIALIZED (
        SELECT request_id, status_code, path_key, handled_at, missing_resource_state
        FROM service_observations
        WHERE service_id = :service_id AND session_id = :session_id
          AND handled_at > :cutoff AND handled_at <= :anchor_at
          AND ingested_at <= :snapshot_at AND permission_decision IS NULL AND NOT profile_only
        ORDER BY handled_at DESC, observation_id
        LIMIT :scan_limit
    ), with_waf AS MATERIALIZED (
        SELECT recent.*, waf.complete, waf.rule_ids, publication.directory_version,
               publication.request_id AS publication_request_id
        FROM recent
        LEFT JOIN web_waf_transactions AS waf
          ON waf.service_id = :service_id AND waf.request_id = recent.request_id
          AND waf.ingested_at <= :snapshot_at
        LEFT JOIN LATERAL (
            SELECT directory_version, request_id
            FROM service_directory_publications
            WHERE recent.status_code = 404
              AND service_id = :service_id AND session_id = :session_id
              AND served_at > :cutoff AND served_at < recent.handled_at
              AND ingested_at <= :snapshot_at AND recent.path_key = ANY(path_keys)
            ORDER BY served_at DESC, request_id
            LIMIT 1
        ) AS publication ON TRUE
    )
    SELECT count(*) AS observed_count,
           count(*) FILTER (WHERE status_code = 404) AS not_found_count,
           count(DISTINCT path_key) FILTER (WHERE status_code = 404) AS distinct_not_found_paths,
           count(*) FILTER (WHERE status_code BETWEEN 200 AND 299) AS success_count,
           count(*) FILTER (WHERE complete AND cardinality(rule_ids) = 0) AS waf_no_match_count,
           count(*) FILTER (WHERE complete AND cardinality(rule_ids) > 0) AS waf_matched_count,
           count(*) FILTER (WHERE complete IS DISTINCT FROM TRUE) AS waf_unknown_count,
           count(directory_version) AS served_link_404_count,
           count(*) FILTER (WHERE status_code = 404 AND directory_version IS NULL) AS unknown_link_404_count,
           count(*) FILTER (WHERE missing_resource_state = 'retired') AS retired_404_count,
           count(*) FILTER (WHERE missing_resource_state = 'unlisted' AND directory_version IS NULL) AS unlisted_404_count,
           count(DISTINCT path_key) FILTER (WHERE missing_resource_state = 'unlisted' AND directory_version IS NULL) AS distinct_unlisted_paths,
           coalesce((extract(epoch FROM (
               max(handled_at) FILTER (WHERE missing_resource_state = 'unlisted' AND directory_version IS NULL)
               - min(handled_at) FILTER (WHERE missing_resource_state = 'unlisted' AND directory_version IS NULL)
           )) * 1000)::integer, 0) AS unlisted_span_ms,
           count(DISTINCT path_key) FILTER (WHERE missing_resource_state = 'retired') AS distinct_retired_paths,
           coalesce((extract(epoch FROM (
               max(handled_at) FILTER (WHERE missing_resource_state = 'retired')
               - min(handled_at) FILTER (WHERE missing_resource_state = 'retired')
           )) * 1000)::integer, 0) AS retired_span_ms,
           (array_agg(request_id ORDER BY handled_at DESC, request_id)
               FILTER (WHERE missing_resource_state = 'unlisted' AND directory_version IS NULL))[1:12] AS unlisted_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id)
               FILTER (WHERE missing_resource_state = 'retired'))[1:12] AS retired_ids,
           CASE WHEN count(DISTINCT directory_version) = 1
                AND count(directory_version) = count(*) FILTER (WHERE status_code = 404)
                THEN min(directory_version)
           END AS common_directory_version,
           ARRAY(
               SELECT DISTINCT rule_id
               FROM with_waf CROSS JOIN LATERAL unnest(rule_ids) AS rule_id
               WHERE complete
               ORDER BY rule_id
               LIMIT 16
           ) AS waf_rule_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id))[1:12] AS observed_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE status_code = 404))[1:12] AS missing_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE status_code BETWEEN 200 AND 299))[1:12] AS success_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE complete AND cardinality(rule_ids) = 0))[1:12] AS waf_none_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE complete AND cardinality(rule_ids) > 0))[1:12] AS waf_match_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE complete IS DISTINCT FROM TRUE))[1:12] AS waf_unknown_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE directory_version IS NOT NULL))[1:12] AS served_ids,
           (array_agg(publication_request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE directory_version IS NOT NULL))[1:12] AS publication_ids,
           (array_agg(request_id ORDER BY handled_at DESC, request_id) FILTER (WHERE status_code = 404 AND directory_version IS NULL))[1:12] AS unknown_link_ids
    FROM with_waf
""")


def summarize(
    db: Session, anchor: ServiceObservation, cutoff: datetime, snapshot_at: datetime
) -> tuple[WebSummary | PermissionSummary, str | None, dict]:
    db.execute(text("SET LOCAL statement_timeout = '250ms'"))
    params = {
        "service_id": anchor.service_id,
        "session_id": anchor.session_id,
        "cutoff": cutoff,
        "anchor_at": anchor.handled_at,
        "snapshot_at": snapshot_at,
        "scan_limit": ROW_BUDGET + 1,
    }
    if anchor.permission_decision is not None:
        row = dict(db.execute(PERMISSION_SUMMARY, params).mappings().one())
        truncated = row.pop("scanned") > ROW_BUDGET
        sampled = row.pop("observed_ids") or []
        fields = detach_evidence(row, PERMISSION_SOURCES)
        fields["truncated"] = field_evidence("permission", sampled)
        return PermissionSummaryV2(**row, truncated=truncated), None, fields
    row = dict(db.execute(SESSION_SUMMARY, params).mappings().one())
    unknown, observed = row["waf_unknown_count"], row["observed_count"]
    coverage = "unknown" if not observed or unknown == observed else "partial" if unknown else "complete"
    version = row.pop("common_directory_version")
    publications = row.pop("publication_ids") or []
    row["served_ids"] = (row["served_ids"] or []) + publications
    sampled = row["observed_ids"] or []
    fields = detach_evidence(row, SESSION_SOURCES)
    fields["waf_coverage"] = field_evidence("waf_at_snapshot", sampled)
    behavior_fields = (
        "retired_404_count", "unlisted_404_count", "distinct_unlisted_paths", "unlisted_span_ms",
        "distinct_retired_paths", "retired_span_ms",
    )
    behavior = {key: row.pop(key) for key in behavior_fields}
    unlisted, retired = row.pop("unlisted_ids") or [], row.pop("retired_ids") or []
    if unlisted or retired:
        for key in behavior_fields:
            fields[key] = field_evidence(
                "application", retired if key.startswith("retired") else unlisted,
            )
        return WebBehaviorSummary(**row, **behavior, waf_coverage=coverage, truncated=observed > ROW_BUDGET), version, fields
    return WebSummary(**row, waf_coverage=coverage, truncated=observed > ROW_BUDGET), version, fields
