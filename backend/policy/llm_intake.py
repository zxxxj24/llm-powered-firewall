"""Policy-centre intake for LLM verdicts.

Shared by the internal API endpoint and the LLM worker so there is exactly one
authorisation path: a verdict is recorded, then the *policy centre* decides
whether it justifies a policy.  A verdict never executes anything and never
overwrites the frozen event confidence.
"""

from __future__ import annotations

from sqlalchemy import select

from backend.core.config import get_settings
from backend.core.exceptions import AppError
from backend.models.analysis import AnalysisRequest
from backend.models.policy import Policy
from backend.models.security_event import SecurityEvent
from backend.policy.service import (
    LLM_AUTO_APPROVE_CONFIDENCE,
    is_whitelisted,
    submit_policy,
)
from backend.schemas.llm import LLMVerdictCreate, LLMVerdictRead
from backend.schemas.policy import PolicyCreate, PolicySelector


def _load_event(db, event_id: str) -> SecurityEvent:
    event = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == event_id))
    if event is None:
        raise AppError(
            f"Event {event_id!r} not found; a verdict without evidence is not accepted",
            code="event_not_found",
            status_code=404,
        )
    return event


def _record_verdict(db, payload: LLMVerdictCreate, event: SecurityEvent) -> AnalysisRequest:
    request = db.scalar(
        select(AnalysisRequest).where(AnalysisRequest.event_id == event.event_id)
    )
    existing = request is not None
    if request is None:
        request = AnalysisRequest(
            event_id=event.event_id,
            source=event.source,
            confidence=event.confidence,
            event_confidence=(
                event.event_confidence
                if event.event_confidence is not None
                else event.confidence
            ),
        )
        db.add(request)
    if existing and payload.analysis_id is not None and request.analysis_id != payload.analysis_id:
        raise AppError(
            "analysis_id does not match the queue row for this event",
            code="analysis_id_mismatch",
            status_code=409,
        )
    # The verdict never overwrites the frozen event confidence.
    request.llm_verdict = payload.llm_verdict
    request.llm_confidence = payload.llm_confidence
    request.status = "completed"
    request.response = {
        "llm_verdict": payload.llm_verdict,
        "llm_confidence": payload.llm_confidence,
        "attack_type": payload.attack_type,
        "severity": payload.severity,
        "rationale": payload.rationale,
        "evidence_refs": payload.evidence_refs,
        "recommended_action": payload.recommended_action,
        "model": payload.model,
        "prompt_version": payload.prompt_version,
        "input_hash": payload.input_hash,
    }
    request.model = payload.model
    request.prompt_version = payload.prompt_version
    event.analysis_status = "completed"
    db.commit()
    db.refresh(request)
    return request


def submit_llm_verdict(db, payload: LLMVerdictCreate) -> LLMVerdictRead:
    """Record a verdict and, if justified, hand a policy to the policy centre."""
    settings = get_settings()
    if settings.firewall_mode != "legacy":
        raise AppError(
            "Legacy LLM verdict submission is disabled in Web mode",
            code="legacy_llm_verdict_disabled",
            status_code=403,
        )
    event = _load_event(db, payload.event_id)

    for ref in payload.evidence_refs:
        exists = db.scalar(
            select(SecurityEvent.event_id).where(SecurityEvent.event_id == ref)
        )
        if exists is None:
            raise AppError(
                f"evidence_refs contains unknown event_id {ref!r}",
                code="evidence_ref_not_found",
                status_code=422,
            )

    request = _record_verdict(db, payload, event)

    if payload.llm_verdict != "malicious":
        return LLMVerdictRead(
            analysis_id=request.analysis_id,
            event_id=event.event_id,
            llm_verdict=payload.llm_verdict,
            llm_confidence=payload.llm_confidence,
            accepted=False,
            reason=f"verdict {payload.llm_verdict!r} does not justify a block",
        )

    src_ip = event.src_ip
    if not src_ip:
        raise AppError(
            "Event has no src_ip; v1 dynamic blocking is source-IP scoped only",
            code="policy_scope_not_supported",
            status_code=422,
        )
    if is_whitelisted(src_ip):
        raise AppError(
            "Refusing to block a whitelisted address",
            code="policy_whitelisted",
            status_code=409,
        )

    auto_approve = payload.llm_confidence >= LLM_AUTO_APPROVE_CONFIDENCE
    policy = submit_policy(
        db,
        PolicyCreate(
            name=f"llm block {src_ip}"[:128],
            action="block",
            ttl_seconds=settings.policy_default_ttl_seconds,
            reason=(
                f"llm verdict malicious (confidence {payload.llm_confidence:.2f}) "
                f"for event {event.event_id}"
            )[:2000],
            selector=PolicySelector(src_ip=src_ip),
            confidence=payload.llm_confidence,
        ),
        source="llm",
        created_by=payload.model[:64],
        evidence_event_id=event.event_id,
        dedupe_key=f"llm:{event.event_id}",
        auto_approve=auto_approve,
    )

    return LLMVerdictRead(
        analysis_id=request.analysis_id,
        event_id=event.event_id,
        llm_verdict=payload.llm_verdict,
        llm_confidence=payload.llm_confidence,
        policy_id=policy.policy_id,
        policy_state=policy.state,
        accepted=True,
        reason=(
            "policy approved for the executor"
            if policy.state == "approved"
            else f"policy held in {policy.state!r}; it needs authorisation"
        ),
    )
