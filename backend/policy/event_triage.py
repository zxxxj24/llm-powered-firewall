"""Read-only event dispositions derived from recorded execution and review state."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models.analysis import AnalysisRequest
from backend.models.policy import Policy
from backend.models.security_event import SecurityEvent
from backend.models.service_control import ServiceControl, ServiceObservation
from backend.schemas.event import EventInvestigation, EventRead
from backend.schemas.web_review import CONTRACT


def event_disposition(event, analysis_status, review_action, control_state, policy_state):
    if event.collector == "offline" or event.detection_task_id is not None:
        return "offline_result"
    if event.source == "coraza" and event.collector == "web_waf" and event.verdict == "rejected":
        return "waf_rejected"
    if event.source == "suricata" and event.collector == "realtime" and event.verdict == "dropped":
        return "ips_drop_reported"
    if control_state:
        return f"control_{control_state}"
    if policy_state:
        return f"policy_{policy_state}"
    if analysis_status in {"queued", "processing"}:
        return "review_pending"
    if analysis_status == "failed":
        return "review_failed"
    if review_action == "monitor":
        return "monitoring"
    if analysis_status == "completed":
        return "reviewed_without_control"
    return "not_enforced" if event.label == "attack" or event.action == "alert" else "recorded"


def read_events(db: Session, events: list[SecurityEvent]) -> list[EventRead]:
    if not events:
        return []
    review_rows = db.execute(select(
        AnalysisRequest.event_id, AnalysisRequest.status, AnalysisRequest.decision_action, ServiceControl.state,
    ).outerjoin(ServiceControl, ServiceControl.review_id == AnalysisRequest.analysis_id)
      .where(AnalysisRequest.event_id.in_([event.event_id for event in events])))
    review = {key: (status, action, control) for key, status, action, control in review_rows}
    policy_ids = [event.policy_id for event in events if event.policy_id]
    policies = dict(db.execute(select(Policy.policy_id, Policy.state).where(
        Policy.policy_id.in_(policy_ids),
    )).tuples().all()) if policy_ids else {}
    results = []
    for event in events:
        status, action, control = review.get(event.event_id, (event.analysis_status, None, None))
        result = EventRead.model_validate(event)
        result.disposition = event_disposition(event, status, action, control, policies.get(event.policy_id))
        results.append(result)
    return results


def investigate_event(db: Session, event: SecurityEvent, service_id: str) -> EventInvestigation:
    result = EventInvestigation(event=read_events(db, [event])[0])
    data = event.normalized_data or {}
    if event.collector == "web_waf" and data.get("service_id") == service_id:
        if isinstance(data.get("request_id"), str):
            try:
                result.request_id = UUID(data["request_id"])
            except ValueError:
                pass
    # A directory fault retains the exact originating review event in its metadata.
    review_event_id = data.get("review_event_id") if event.event_type == "stale_directory_links" else event.event_id
    job = db.scalar(select(AnalysisRequest).where(AnalysisRequest.event_id == review_event_id))
    if job is None:
        return result
    result.review_action = job.decision_action
    recommendation = job.response or {}
    result.review_reason = job.failure_reason or recommendation.get("reason") or job.reason
    result.review_assessment = recommendation.get("assessment") or job.llm_verdict
    result.reviewed_at = job.decided_at
    if job.contract_version == CONTRACT and job.anchor_observation_id:
        anchor = db.get(ServiceObservation, job.anchor_observation_id)
        if anchor is not None and anchor.service_id == service_id:
            result.request_id = anchor.request_id
            result.web_review_id = job.analysis_id
            result.control_id = db.scalar(select(ServiceControl.control_id).where(
                ServiceControl.review_id == job.analysis_id, ServiceControl.service_id == service_id,
            ))
    return result
