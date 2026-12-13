"""Enqueue the bounded Web review signal in the observation transaction."""

from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.models.service_control import ServiceObservation
from backend.schemas.service_controls import HandledObservation
from backend.schemas.web_review import CONTRACT

CONTEXT_WINDOW = timedelta(seconds=60)
REVIEW_BUDGET = timedelta(seconds=8)


def enqueue(
    db: Session, service_id: str, observation: HandledObservation, now: datetime, mode: str
) -> None:
    if mode == "off" or observation.status_code != 404:
        return
    session_id = observation.session_id
    existing = db.scalar(
        select(AnalysisRequest.analysis_id)
        .join(ServiceObservation, ServiceObservation.observation_id == AnalysisRequest.anchor_observation_id)
        .where(
            AnalysisRequest.contract_version == CONTRACT,
            ServiceObservation.service_id == service_id,
            ServiceObservation.session_id == session_id,
            AnalysisRequest.created_at > now - CONTEXT_WINDOW,
        ).limit(1)
    )
    if existing is not None:
        return
    anchor_id = observation.observation_id
    anchor_at = observation.handled_at
    if session_id is not None:
        recent = list(db.scalars(
            select(ServiceObservation)
            .where(
                ServiceObservation.service_id == service_id,
                ServiceObservation.session_id == session_id,
                ServiceObservation.status_code == 404,
                ServiceObservation.handled_at > now - CONTEXT_WINDOW,
                ServiceObservation.handled_at <= now,
            ).order_by(ServiceObservation.handled_at.desc(), ServiceObservation.observation_id.desc())
             .limit(4)
        ))
        if len(recent) != 4:
            return
        anchor_id = recent[0].observation_id
        anchor_at = recent[0].handled_at

    event_id = f"web:repeated-not-found:{anchor_id}"
    status = "queued" if session_id is not None else "skipped"
    db.add(SecurityEvent(
        event_id=event_id, event_time=anchor_at, source="web_service",
        event_type="behavior_anomaly", protocol="HTTP", severity=3, label="unknown",
        action="alert", verdict="unknown", confidence=0.6, event_confidence=0.6,
        analysis_status=status, decision_route="llm_review",
        normalized_data={"signal": "repeated_not_found" if session_id else "unattributed_not_found",
                         "review_mode": mode},
    ))
    db.add(AnalysisRequest(
        event_id=event_id, source="web_service", status=status,
        confidence=0.6, event_confidence=0.6, contract_version=CONTRACT,
        created_at=now, updated_at=now, deadline_at=now + REVIEW_BUDGET,
        decided_at=now if session_id is None else None,
        anchor_observation_id=anchor_id,
        failure_reason="untrusted_session" if session_id is None else None,
        decision_action="monitor" if session_id is None else None,
    ))
