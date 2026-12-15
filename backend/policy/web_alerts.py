"""Enqueue the bounded Web review signal in the observation transaction."""

from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.models.service_control import ServiceObservation
from backend.policy.web_governance import matching_exception
from backend.schemas.service_controls import HandledObservation
from backend.schemas.web_review import CONTRACT, PERSISTENT_TARGET_MS

CONTEXT_WINDOW = timedelta(seconds=60)
REVIEW_BUDGET = timedelta(seconds=8)


def directory_alert_id(anchor_id: UUID) -> str:
    return f"web:stale-directory:{anchor_id}"


def enqueue(
    db: Session, service_id: str, observation: HandledObservation, now: datetime, mode: str
) -> None:
    permission_denial = observation.permission_decision is not None and observation.status_code == 403
    if mode == "off" or (observation.status_code != 404 and not permission_denial):
        return
    signal_scope = (
        ServiceObservation.permission_decision.is_not(None) if permission_denial
        else ServiceObservation.permission_decision.is_(None)
    )
    session_id = observation.session_id
    prefix = "web:permission-denial:" if permission_denial else "web:repeated-not-found:"
    anchor_id, anchor_at = observation.observation_id, observation.handled_at
    if session_id is not None:
        trigger_count = 3 if permission_denial else 4
        scope = (
            ServiceObservation.service_id == service_id,
            ServiceObservation.session_id == session_id,
            ServiceObservation.status_code == observation.status_code,
            signal_scope,
            ServiceObservation.profile_only.is_(False),
            ServiceObservation.handled_at > now - CONTEXT_WINDOW,
            ServiceObservation.handled_at <= now,
        )
        recent = list(db.scalars(select(ServiceObservation).where(*scope)
                                .order_by(ServiceObservation.handled_at.desc(), ServiceObservation.observation_id.desc())
                                .limit(trigger_count)))
        if len(recent) != trigger_count:
            return
        anchor = recent[0]
        anchor_id, anchor_at = anchor.observation_id, anchor.handled_at
        if (anchor.missing_resource_state == "unlisted"
                and all(row.path_key == anchor.path_key and row.missing_resource_state == "unlisted" for row in recent)):
            earlier = db.scalar(select(ServiceObservation.request_id).where(
                *scope, ServiceObservation.path_key == anchor.path_key,
                ServiceObservation.missing_resource_state == "unlisted",
                ServiceObservation.handled_at <= anchor_at - timedelta(milliseconds=PERSISTENT_TARGET_MS),
            ).limit(1))
            if earlier is not None:
                prefix = "web:repeated-target:"
    queued_at = db.scalar(select(func.clock_timestamp()))
    existing = db.scalar(
        select(AnalysisRequest.analysis_id)
        .join(ServiceObservation, ServiceObservation.observation_id == AnalysisRequest.anchor_observation_id)
        .where(
            AnalysisRequest.contract_version == CONTRACT,
            ServiceObservation.service_id == service_id,
            ServiceObservation.session_id == session_id,
            signal_scope,
            AnalysisRequest.event_id.startswith(prefix),
            AnalysisRequest.created_at > queued_at - CONTEXT_WINDOW,
        ).limit(1)
    )
    if existing is not None:
        return
    event_id = f"{prefix}{anchor_id}"
    signal = "repeated_permission_denial" if permission_denial else (
        "repeated_not_found" if session_id else "unattributed_not_found"
    )
    if permission_denial:
        exception_signal = "repeated_permission_denial"
    elif prefix == "web:repeated-target:":
        exception_signal = "repeated_target"
    else:
        exception_signal = "repeated_not_found"
    exception = matching_exception(db, service_id, exception_signal, recent, now)
    if exception is not None:
        db.add(SecurityEvent(
            event_id=event_id, event_time=anchor_at, source="web_service",
            event_type="behavior_anomaly", protocol="HTTP", severity=2, label="unknown",
            action="observe", verdict="unknown", confidence=0.6, event_confidence=0.6,
            analysis_status="not_required", decision_route="record",
            normalized_data={
                "signal": signal, "review_mode": mode,
                "suppressed_by_exception": str(exception.exception_id),
            },
        ))
        return
    status = "queued" if session_id is not None else "skipped"
    db.add(SecurityEvent(
        event_id=event_id, event_time=anchor_at, source="web_service",
        event_type="behavior_anomaly", protocol="HTTP", severity=3, label="unknown",
        action="alert", verdict="unknown", confidence=0.6, event_confidence=0.6,
        analysis_status=status, decision_route="llm_review",
        normalized_data={"signal": signal, "review_mode": mode},
    ))
    db.add(AnalysisRequest(
        event_id=event_id, source="web_service", status=status,
        confidence=0.6, event_confidence=0.6, contract_version=CONTRACT,
        created_at=queued_at, updated_at=queued_at, deadline_at=queued_at + REVIEW_BUDGET,
        decided_at=queued_at if session_id is None else None,
        anchor_observation_id=anchor_id,
        failure_reason="untrusted_session" if session_id is None else None,
        decision_action="monitor" if session_id is None else None,
    ))
