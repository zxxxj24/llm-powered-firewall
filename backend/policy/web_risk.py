"""Explainable Web review risk scoring from frozen evidence.

This score is a triage aid, not an execution authorization.  It never feeds
``event_confidence`` or ``llm_confidence`` and a high score still requires the
normal policy-centre evidence checks before any service control is approved.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.llm.web_context import ROW_BUDGET
from backend.models.service_control import ServiceObservation
from backend.schemas.web_review import (
    CorazaWebSummary,
    LegacyWebSummary,
    PermissionSummary,
    RouteDeviationSummary,
    StoredWebSummary,
    WebBehaviorSummary,
    WebSummary,
)

CONTEXT_SUMMARY = text("""
    WITH recent AS MATERIALIZED (
        SELECT request_id, status_code, permission_decision, missing_resource_state,
               automation_kind, referrer_kind, resource_units
        FROM service_observations
        WHERE service_id = :service_id AND session_id = :session_id
          AND handled_at > :cutoff AND handled_at <= :anchor_at
          AND ingested_at <= :snapshot_at AND NOT profile_only
        ORDER BY handled_at DESC, observation_id
        LIMIT :scan_limit
    )
    SELECT count(*) AS context_observed_count,
           count(*) FILTER (WHERE permission_decision IS NOT NULL) AS permission_observed_count,
           count(*) FILTER (WHERE permission_decision IS NULL) AS application_observed_count,
           count(*) FILTER (WHERE permission_decision IS NULL AND status_code = 404) AS context_not_found_count,
           count(*) FILTER (WHERE permission_decision IS NULL AND status_code = 404
                             AND missing_resource_state = 'unlisted') AS context_unlisted_404_count,
           count(*) FILTER (WHERE permission_decision IS NULL AND status_code = 404
                             AND automation_kind IS NOT NULL) AS automation_404_count,
           count(*) FILTER (WHERE permission_decision IS NULL AND status_code = 404
                             AND missing_resource_state = 'unlisted'
                             AND referrer_kind = 'external') AS external_referrer_unlisted_404_count,
           count(*) FILTER (WHERE permission_decision IS NOT NULL
                             AND automation_kind IS NOT NULL) AS permission_automation_count,
           count(*) FILTER (WHERE automation_kind IS NOT NULL) AS automation_observation_count,
           coalesce(sum(resource_units), 0) AS resource_units_total
    FROM recent
""")


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    band: str
    factors: dict[str, Any]


def _band(score: int) -> str:
    if score >= 75:
        return "high"
    if score >= 50:
        return "medium"
    return "low"


def load_context(
    db: Session, anchor: ServiceObservation, cutoff: datetime, snapshot_at: datetime,
) -> dict[str, int]:
    if anchor.session_id is None:
        return {key: 0 for key in (
            "context_observed_count", "permission_observed_count", "application_observed_count",
            "context_not_found_count", "context_unlisted_404_count", "automation_404_count",
            "external_referrer_unlisted_404_count", "permission_automation_count",
            "automation_observation_count", "resource_units_total",
        )}
    row = db.execute(CONTEXT_SUMMARY, {
        "service_id": anchor.service_id, "session_id": anchor.session_id,
        "cutoff": cutoff, "anchor_at": anchor.handled_at, "snapshot_at": snapshot_at,
        "scan_limit": ROW_BUDGET + 1,
    }).mappings().one()
    return {key: int(value or 0) for key, value in row.items()}


def assess_risk(summary: StoredWebSummary, context: dict[str, int]) -> RiskAssessment:
    adjustments: list[dict[str, Any]] = []

    def adjust(name: str, delta: int, detail: str) -> None:
        adjustments.append({"factor": name, "delta": delta, "detail": detail})

    if isinstance(summary, PermissionSummary):
        signal = "repeated_permission_denial"
        base = 50 + 10 * min(summary.distinct_unexplained_resources, 3)
        if (
            context["permission_observed_count"] > 0
            and context["permission_automation_count"] >= context["permission_observed_count"]
        ):
            adjust("known_automation", -40, "服务报告本次权限观测全部来自已知自动化")
    elif isinstance(summary, RouteDeviationSummary):
        signal = "route_session_deviation"
        base = 60
    elif isinstance(summary, WebBehaviorSummary):
        signal = "repeated_not_found"
        if summary.persistent_target():
            base = 75
        elif summary.rapid_unlisted():
            base = 55
        else:
            base = 50
        if (
            context["context_not_found_count"] > 0
            and context["automation_404_count"] >= context["context_not_found_count"]
        ):
            adjust("known_automation", -40, "服务报告本次 404 观测全部来自已知自动化")
        if (
            context["context_unlisted_404_count"] > 0
            and context["external_referrer_unlisted_404_count"] >= context["context_unlisted_404_count"]
        ):
            adjust("external_referrer", -10, "本次未登记 404 全部带外部来源")
    elif isinstance(summary, (WebSummary, CorazaWebSummary, LegacyWebSummary)):
        signal = "repeated_not_found"
        base = 50
        if (
            context["context_not_found_count"] > 0
            and context["automation_404_count"] >= context["context_not_found_count"]
        ):
            adjust("known_automation", -40, "服务报告本次 404 观测全部来自已知自动化")
        if (
            context["context_unlisted_404_count"] > 0
            and context["external_referrer_unlisted_404_count"] >= context["context_unlisted_404_count"]
        ):
            adjust("external_referrer", -10, "本次未登记 404 全部带外部来源")
    else:  # pragma: no cover - exhaustive over StoredWebSummary
        signal, base = "web_review", 50

    score = max(0, min(100, base + sum(item["delta"] for item in adjustments)))
    factors = {
        "version": "web-risk-v1",
        "signal": signal,
        "base": base,
        "adjustments": adjustments,
        "evidence": {
            "context_observed_count": context["context_observed_count"],
            "context_not_found_count": context["context_not_found_count"],
            "context_unlisted_404_count": context["context_unlisted_404_count"],
            "automation_404_count": context["automation_404_count"],
            "external_referrer_unlisted_404_count": context["external_referrer_unlisted_404_count"],
            "permission_observed_count": context["permission_observed_count"],
            "permission_automation_count": context["permission_automation_count"],
            "resource_units_total": context["resource_units_total"],
        },
    }
    return RiskAssessment(score=score, band=_band(score), factors=factors)
