"""Lease and resolve Web reviews without holding a transaction during inference."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from sqlalchemy import and_, or_, select, update
from sqlalchemy.orm import Session

from backend.llm.web_context import summarize
from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.models.service_control import ServiceObservation
from backend.policy.service_controls import approve, authorization_window, lock_subject
from backend.policy.web_alerts import CONTEXT_WINDOW
from backend.schemas.web_review import CONTRACT, PROMPT_VERSION, InferenceRead, WebRecommendation, WebSummary

MAX_ATTEMPTS = 2
LEASE = timedelta(seconds=6)


@dataclass(frozen=True)
class Claim:
    analysis_id: UUID
    token: UUID
    expires_at: datetime


def _resolve(
    db: Session, job: AnalysisRequest, status: str, action: str, failure_reason: str | None,
) -> None:
    job.status = status
    job.decision_action = action
    job.failure_reason = failure_reason
    job.decided_at = datetime.now(timezone.utc)
    job.claim_token = None
    job.lease_until = None
    db.execute(update(SecurityEvent).where(SecurityEvent.event_id == job.event_id).values(analysis_status=status))


def claim_one(db: Session, service_id: str) -> Claim | None:
    now = datetime.now(timezone.utc)
    with db.begin():
        scoped = (
            select(AnalysisRequest)
            .join(ServiceObservation, ServiceObservation.observation_id == AnalysisRequest.anchor_observation_id)
            .where(AnalysisRequest.contract_version == CONTRACT, ServiceObservation.service_id == service_id)
        )
        expired = list(db.scalars(
            scoped.where(
                AnalysisRequest.status.in_(("queued", "processing")),
                or_(
                    AnalysisRequest.deadline_at <= now,
                    and_(AnalysisRequest.attempts >= MAX_ATTEMPTS, AnalysisRequest.lease_until <= now),
                ),
            ).limit(16).with_for_update(of=AnalysisRequest, skip_locked=True)
        ))
        for job in expired:
            reason = "deadline_exceeded" if job.deadline_at <= now else "attempts_exhausted"
            _resolve(db, job, "skipped", "monitor", reason)
        db.flush()

        job = db.scalar(scoped.where(
            AnalysisRequest.deadline_at > now,
            AnalysisRequest.attempts < MAX_ATTEMPTS,
            or_(
                AnalysisRequest.status == "queued",
                and_(AnalysisRequest.status == "processing", AnalysisRequest.lease_until <= now),
            ),
        ).order_by(AnalysisRequest.created_at, AnalysisRequest.analysis_id)
          .limit(1).with_for_update(of=AnalysisRequest, skip_locked=True))
        if job is None:
            return None
        job.claim_token = uuid4()
        job.lease_until = min(job.deadline_at, now + LEASE)
        job.attempts += 1
        if job.started_at is None:
            job.started_at = now
        job.status = "processing"
        db.execute(update(SecurityEvent).where(SecurityEvent.event_id == job.event_id).values(
            analysis_status="processing"
        ))
        return Claim(job.analysis_id, job.claim_token, job.lease_until)


def _locked_claim(db: Session, claim: Claim) -> AnalysisRequest | None:
    return db.scalar(select(AnalysisRequest).where(
        AnalysisRequest.analysis_id == claim.analysis_id,
        AnalysisRequest.contract_version == CONTRACT,
        AnalysisRequest.status == "processing",
        AnalysisRequest.claim_token == claim.token,
    ).with_for_update())


def _claim_expired(job: AnalysisRequest, claim: Claim, now: datetime) -> bool:
    return (
        job.deadline_at is None or job.lease_until is None
        or now >= min(claim.expires_at, job.deadline_at, job.lease_until)
    )


def prepare(db: Session, claim: Claim, service_id: str) -> WebSummary | None:
    with db.begin():
        job = _locked_claim(db, claim)
        now = datetime.now(timezone.utc)
        if job is None or _claim_expired(job, claim, now):
            return None
        anchor = db.get(ServiceObservation, job.anchor_observation_id)
        if anchor is None or anchor.service_id != service_id or anchor.session_id is None:
            _resolve(db, job, "skipped", "monitor", "untrusted_session")
            return None
        if job.request_payload is None:
            cutoff = anchor.handled_at - CONTEXT_WINDOW
            summary = summarize(db, anchor, cutoff, now)
            job.request_payload = summary.model_dump()
            job.summary_hash = summary.digest()
            job.summary_at = now
        else:
            summary = WebSummary.model_validate(job.request_payload)
        if not summary.eligible():
            _resolve(db, job, "skipped", "monitor", "insufficient_evidence")
            return None
        return summary


def finish(
    db: Session, claim: Claim, service_id: str, mode: str, ttl_seconds: int,
    *, recommendation: WebRecommendation | None = None, model: str | None = None,
    failure: str | None = None, inference: InferenceRead | None = None,
) -> bool:
    with db.begin():
        job = _locked_claim(db, claim)
        now = datetime.now(timezone.utc)
        if job is None or _claim_expired(job, claim, now):
            return False
        if inference is not None:
            job.inference = inference.model_dump(mode="json")
            if inference.provider in ("deepseek", "openai"):
                job.prompt_version = PROMPT_VERSION
        job.model = model
        if failure is not None:
            _resolve(db, job, "failed", "monitor", failure)
            return True
        if recommendation is None:
            raise ValueError("A recommendation or a failure code is required")
        job.response = recommendation.model_dump()
        if inference is None or inference.provider == "stub":
            job.prompt_version = PROMPT_VERSION
        action = recommendation.action
        if action in ("allow", "monitor"):
            _resolve(db, job, "completed", action, None)
            return True
        if action == "challenge":
            _resolve(db, job, "completed", "monitor", "challenge_unavailable")
            return True
        event = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == job.event_id))
        if mode != "enforce" or not event or (event.normalized_data or {}).get("review_mode") != "enforce":
            _resolve(db, job, "completed", "monitor", "shadow_mode")
            return True

        anchor = db.get(ServiceObservation, job.anchor_observation_id)
        if (
            anchor is None or anchor.service_id != service_id or anchor.session_id is None
            or job.event_id != f"web:repeated-not-found:{anchor.observation_id}"
        ):
            _resolve(db, job, "skipped", "monitor", "untrusted_session")
            return True
        summary = WebSummary.model_validate(job.request_payload)
        if (
            summary.digest() != job.summary_hash or job.summary_at is None
            or not summary.eligible()
            or not {"not_found_count", "distinct_not_found_paths"}.issubset(recommendation.feature_refs)
        ):
            _resolve(db, job, "completed", "monitor", "evidence_binding_failed")
            return True
        lock_subject(db, service_id, anchor.session_id)
        now = datetime.now(timezone.utc)
        if _claim_expired(job, claim, now):
            db.rollback()
            return False
        blocked, cutoff = authorization_window(
            db, service_id, anchor.session_id, now, anchor.handled_at, now - CONTEXT_WINDOW,
        )
        if blocked is not None:
            _resolve(db, job, "completed", "monitor", blocked)
            return True
        verified = summarize(db, anchor, cutoff, job.summary_at)
        now = datetime.now(timezone.utc)
        if _claim_expired(job, claim, now):
            db.rollback()
            return False
        if not verified.eligible():
            _resolve(db, job, "completed", "monitor", "insufficient_evidence")
            return True
        if verified.not_found_count > summary.not_found_count:
            _resolve(db, job, "completed", "monitor", "evidence_binding_failed")
            return True
        approve(
            db, service_id=service_id, session_id=anchor.session_id, observation_id=anchor.observation_id,
            count=verified.not_found_count, now=now, ttl_seconds=ttl_seconds, review_id=job.analysis_id,
        )
        _resolve(db, job, "completed", "rate_limit", None)
        return True
