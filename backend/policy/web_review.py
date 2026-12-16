"""Lease and resolve Web reviews without holding a transaction during inference."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.orm import Session

from backend.llm.web_context import summarize
from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent
from backend.models.service_control import ServiceObservation
from backend.policy.service_controls import approve, authorization_window, lock_subject
from backend.policy.web_alerts import CONTEXT_WINDOW, directory_alert_id
from backend.policy.web_risk import assess_risk, load_context
from backend.schemas.web_evidence import ApprovalEvidence
from backend.schemas.web_review import (
    CONTRACT, STORED_SUMMARY, InferenceRead, PermissionFinding, PermissionSummary,
    RouteDeviationSummary, RouteRecommendation, WebBehaviorFinding, WebBehaviorSummary,
    StoredWebSummary, WebRecommendation, prompt_version,
)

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
    job.decided_at = db.scalar(select(func.clock_timestamp()))
    job.claim_token = None
    job.lease_until = None
    db.execute(update(SecurityEvent).where(SecurityEvent.event_id == job.event_id).values(analysis_status=status))


def claim_one(db: Session, service_id: str, audit_grace: timedelta = timedelta(0)) -> Claim | None:
    with db.begin():
        now = db.scalar(select(func.clock_timestamp()))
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
            AnalysisRequest.created_at <= now - audit_grace,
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


def prepare(db: Session, claim: Claim, service_id: str, min_risk: int = 0) -> StoredWebSummary | None:
    with db.begin():
        job = _locked_claim(db, claim)
        now = db.scalar(select(func.clock_timestamp()))
        if job is None or _claim_expired(job, claim, now):
            return None
        anchor = db.get(ServiceObservation, job.anchor_observation_id)
        if anchor is None or anchor.service_id != service_id or anchor.session_id is None:
            _resolve(db, job, "skipped", "monitor", "untrusted_session")
            return None
        if job.request_payload is None:
            cutoff = anchor.handled_at - CONTEXT_WINDOW
            snapshot_at = db.scalar(select(func.clock_timestamp()))
            summary, directory_version, fields = summarize(db, anchor, cutoff, snapshot_at)
            job.request_payload = summary.model_dump()
            job.evidence_snapshot = fields
            job.summary_hash = summary.digest()
            job.summary_at = snapshot_at
            if directory_version is not None and not isinstance(summary, PermissionSummary) and summary.eligible():
                _record_directory_alert(db, job, anchor, directory_version, summary.not_found_count)
                _resolve(db, job, "skipped", "monitor", "stale_directory_links")
                return None
        else:
            summary = STORED_SUMMARY.validate_python(job.request_payload)
            cutoff = anchor.handled_at - CONTEXT_WINDOW
            snapshot_at = job.summary_at or db.scalar(select(func.clock_timestamp()))
        if not summary.eligible():
            _resolve(db, job, "skipped", "monitor", "insufficient_evidence")
            return None
        risk = assess_risk(summary, load_context(db, anchor, cutoff, snapshot_at))
        job.risk_score = risk.score
        job.risk_band = risk.band
        job.risk_factors = risk.factors
        if min_risk and risk.score < min_risk:
            _resolve(db, job, "skipped", "monitor", "below_risk_threshold")
            event = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == job.event_id))
            if event is not None:
                event.action = "observe"
                event.decision_route = "record"
                event.severity = 2
                event.normalized_data = {
                    **(event.normalized_data or {}),
                    "risk_score": risk.score, "risk_band": risk.band,
                    "suppressed_by_risk": True,
                }
            return None
        return summary


def _record_directory_alert(
    db: Session, job: AnalysisRequest, anchor: ServiceObservation, version: str, count: int,
) -> None:
    db.add(SecurityEvent(
        event_id=directory_alert_id(anchor.observation_id), event_time=anchor.handled_at,
        source="web_service", event_type="stale_directory_links", protocol="HTTP",
        severity=2, label="unknown", action="alert", decision_route="record", analysis_status="not_required",
        normalized_data={
            "scope": "service", "service_id": anchor.service_id, "directory_version": version,
            "not_found_count": count, "review_event_id": job.event_id,
        },
    ))


def finish(
    db: Session, claim: Claim, service_id: str, mode: str, ttl_seconds: int,
    *, recommendation: WebRecommendation | None = None, model: str | None = None,
    failure: str | None = None, inference: InferenceRead | None = None,
) -> bool:
    with db.begin():
        job = _locked_claim(db, claim)
        now = db.scalar(select(func.clock_timestamp()))
        if job is None or _claim_expired(job, claim, now):
            return False
        if inference is not None:
            job.inference = inference.model_dump(mode="json")
        summary = None
        if recommendation is not None or inference is not None:
            summary = STORED_SUMMARY.validate_python(job.request_payload)
            if inference is None or inference.provider != "threshold":
                job.prompt_version = prompt_version(summary)
        job.model = model
        if failure is not None:
            _resolve(db, job, "failed", "monitor", failure)
            return True
        if recommendation is None:
            raise ValueError("A recommendation or a failure code is required")
        if isinstance(summary, PermissionSummary):
            if summary.digest() != job.summary_hash:
                _resolve(db, job, "failed", "monitor", "evidence_binding_failed")
                return True
            if not isinstance(recommendation, PermissionFinding):
                _resolve(db, job, "failed", "monitor", "invalid_model_output")
                return True
            if recommendation.assessment == "suspicious" and summary.distinct_unexplained_resources < 2:
                job.response = recommendation.model_copy(update={
                    "assessment": "inconclusive", "reason": "不足两个不同的无解释拒绝资源，继续观察。",
                    "feature_refs": ["distinct_unexplained_resources"],
                }).model_dump()
                _resolve(db, job, "completed", "monitor", "missing_independent_evidence")
                return True
            if recommendation.action != "rate_limit":
                job.response = recommendation.model_dump()
                _resolve(db, job, "completed", "monitor", None)
                return True

            job.response = recommendation.model_dump()
            if (
                summary.schema_version != "permission-context-v2"
                or recommendation.assessment != "suspicious"
                or summary.permission_denial_count < 3
                or summary.distinct_unexplained_resources < 2
                or "distinct_unexplained_resources" not in recommendation.feature_refs
            ):
                _resolve(db, job, "completed", "monitor", "missing_independent_evidence")
                return True
            event = db.scalar(select(SecurityEvent).where(SecurityEvent.event_id == job.event_id))
            if mode != "enforce" or not event or (event.normalized_data or {}).get("review_mode") != "enforce":
                _resolve(db, job, "completed", "monitor", "shadow_mode")
                return True
            anchor = db.get(ServiceObservation, job.anchor_observation_id)
            if (
                anchor is None or anchor.service_id != service_id or anchor.session_id is None
                or job.event_id != f"web:permission-denial:{anchor.observation_id}"
            ):
                _resolve(db, job, "skipped", "monitor", "untrusted_session")
                return True
            if job.summary_at is None:
                _resolve(db, job, "completed", "monitor", "evidence_binding_failed")
                return True
            lock_subject(db, service_id, anchor.session_id)
            now = db.scalar(select(func.clock_timestamp()))
            if _claim_expired(job, claim, now):
                db.rollback()
                return False
            blocked, cutoff = authorization_window(
                db, service_id, anchor.session_id, now, anchor.handled_at, now - CONTEXT_WINDOW,
            )
            if blocked is not None:
                _resolve(db, job, "completed", "monitor", blocked)
                return True
            verified, _, verified_fields = summarize(db, anchor, cutoff, job.summary_at)
            now = db.scalar(select(func.clock_timestamp()))
            if _claim_expired(job, claim, now):
                db.rollback()
                return False
            if (
                not isinstance(verified, PermissionSummary)
                or not verified.eligible()
                or verified.permission_denial_count < 3
                or verified.distinct_unexplained_resources < 2
            ):
                _resolve(db, job, "completed", "monitor", "insufficient_evidence")
                return True
            approve(
                db, service_id=service_id, session_id=anchor.session_id, observation_id=anchor.observation_id,
                count=verified.distinct_unexplained_resources, now=now, ttl_seconds=ttl_seconds,
                review_id=job.analysis_id,
                approval_evidence=ApprovalEvidence(
                    method="verified_permission_review", window_start=cutoff,
                    evidence_request_ids=verified_fields["distinct_unexplained_resources"]["request_ids"],
                    checks=["trusted_session", "summary_hash", "no_existing_control",
                            "recomputed_permission_denials", "two_distinct_unexplained_resources"],
                ),
            )
            _resolve(db, job, "completed", "rate_limit", None)
            return True
        if isinstance(summary, WebBehaviorSummary):
            if summary.digest() != job.summary_hash or not summary.eligible():
                _resolve(db, job, "failed", "monitor", "evidence_binding_failed")
            elif not isinstance(recommendation, WebBehaviorFinding):
                _resolve(db, job, "failed", "monitor", "invalid_model_output")
            elif recommendation.assessment == "suspicious" and not (
                summary.rapid_unlisted() or summary.persistent_target() or summary.retired_burst()
            ):
                job.response = recommendation.model_copy(update={
                    "assessment": "inconclusive", "reason": "应用目录记录与访问节奏不足以支持可疑标记。",
                    "feature_refs": ["distinct_unlisted_paths", "unlisted_span_ms"],
                }).model_dump()
                _resolve(db, job, "completed", "monitor", "missing_independent_evidence")
            else:
                job.response = recommendation.model_dump()
                _resolve(db, job, "completed", "monitor", None)
            return True
        if isinstance(summary, RouteDeviationSummary):
            if summary.digest() != job.summary_hash or not summary.eligible():
                _resolve(db, job, "failed", "monitor", "evidence_binding_failed")
            elif not isinstance(recommendation, RouteRecommendation):
                _resolve(db, job, "failed", "monitor", "invalid_model_output")
            else:
                job.response = recommendation.model_dump()
                _resolve(db, job, "completed", "monitor",
                         "shadow_mode" if recommendation.action == "rate_limit" else None)
            return True
        job.response = recommendation.model_dump()
        action = recommendation.action
        if job.request_payload["schema_version"] == "context-v3" and action != "monitor":
            _resolve(db, job, "completed", "monitor", "missing_independent_evidence")
            return True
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
        if (
            summary is None or summary.digest() != job.summary_hash or job.summary_at is None
            or not summary.eligible()
            or not {"not_found_count", "distinct_not_found_paths"}.issubset(recommendation.feature_refs)
        ):
            _resolve(db, job, "completed", "monitor", "evidence_binding_failed")
            return True
        lock_subject(db, service_id, anchor.session_id)
        now = db.scalar(select(func.clock_timestamp()))
        if _claim_expired(job, claim, now):
            db.rollback()
            return False
        blocked, cutoff = authorization_window(
            db, service_id, anchor.session_id, now, anchor.handled_at, now - CONTEXT_WINDOW,
        )
        if blocked is not None:
            _resolve(db, job, "completed", "monitor", blocked)
            return True
        verified, _, verified_fields = summarize(db, anchor, cutoff, job.summary_at)
        now = db.scalar(select(func.clock_timestamp()))
        if _claim_expired(job, claim, now):
            db.rollback()
            return False
        if isinstance(verified, PermissionSummary) or not verified.eligible():
            _resolve(db, job, "completed", "monitor", "insufficient_evidence")
            return True
        if verified.not_found_count > summary.not_found_count:
            _resolve(db, job, "completed", "monitor", "evidence_binding_failed")
            return True
        approve(
            db, service_id=service_id, session_id=anchor.session_id, observation_id=anchor.observation_id,
            count=verified.not_found_count, now=now, ttl_seconds=ttl_seconds, review_id=job.analysis_id,
            approval_evidence=ApprovalEvidence(
                method="verified_web_review", window_start=cutoff,
                evidence_request_ids=verified_fields["not_found_count"]["request_ids"],
                checks=["trusted_session", "summary_hash", "no_existing_control", "recomputed_404_threshold"],
            ),
        )
        _resolve(db, job, "completed", "rate_limit", None)
        return True
