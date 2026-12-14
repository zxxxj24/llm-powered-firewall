"""Resolve platform evidence using service and ingress request identifiers."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session, aliased

from backend.models.analysis import AnalysisRequest
from backend.models.service_control import DirectoryPublication, ServiceControl, ServiceObservation
from backend.models.web_waf import WebIngressReceipt, WebWafTransaction
from backend.schemas.web_evidence import (
    ApplicationEvidence, ApprovalEvidence, ApprovalSample, ControlBehaviorEvidence, ControlEvidence,
    DirectoryEvidence, FieldEvidence, LimitWafState, OutcomeEvidence, ReceiptEvidence, RequestEvidence,
    ReviewEvidence, RuleEvidence,
)

BEHAVIOR_ROW_LIMIT = 1000
REVIEW_EVIDENCE_LIMIT = 24


def application_rows(db: Session, service_id: str, request_id: UUID) -> list[ServiceObservation]:
    return list(db.scalars(select(ServiceObservation).where(
        ServiceObservation.service_id == service_id, ServiceObservation.request_id == request_id,
    ).order_by(ServiceObservation.handled_at, ServiceObservation.observation_id).limit(8)))


def combine_request_evidence(
    request_id: UUID, observations: list[ServiceObservation], receipt: WebIngressReceipt | None,
    audit: WebWafTransaction | None, directory: DirectoryPublication | None,
) -> RequestEvidence:
    return RequestEvidence(
        request_id=request_id,
        ingress=ReceiptEvidence(status_code=receipt.status_code, returned_at=receipt.returned_at,
                                response_bytes=receipt.response_bytes) if receipt else None,
        application=[ApplicationEvidence(
            status_code=row.status_code, handled_at=row.handled_at,
            trusted_session=row.session_id is not None, route_group=row.route_group,
            permission_decision=row.permission_decision, resource_ref=row.path_key[:12] if row.path_key else None,
        ) for row in observations],
        waf=RuleEvidence(
            coraza_transaction_id=audit.coraza_transaction_id, observed_at=audit.observed_at,
            complete=audit.complete, interrupted=audit.interrupted, rule_ids=audit.rule_ids,
        ) if audit else None,
        directory=DirectoryEvidence(
            directory_version=directory.directory_version, served_at=directory.served_at,
            link_count=len(directory.path_keys),
        ) if directory else None,
        request_method=audit.request_method if audit else None,
        request_path=audit.request_path if audit else None,
        request_excerpt=audit.request_excerpt if audit else None,
    )


def request_evidence(db: Session, service_id: str, request_id: UUID) -> RequestEvidence | None:
    receipt = db.get(WebIngressReceipt, (service_id, request_id))
    observations = application_rows(db, service_id, request_id)
    audit = db.scalar(select(WebWafTransaction).where(
        WebWafTransaction.service_id == service_id, WebWafTransaction.request_id == request_id,
    ))
    directory = db.get(DirectoryPublication, (service_id, request_id))
    if receipt is None and not observations and audit is None and directory is None:
        return None
    return combine_request_evidence(request_id, observations, receipt, audit, directory)


def review_requests(db: Session, service_id: str, ids: list[UUID]) -> list[RequestEvidence]:
    ranked = select(ServiceObservation, func.row_number().over(
        partition_by=ServiceObservation.request_id,
        order_by=(ServiceObservation.handled_at, ServiceObservation.observation_id),
    ).label("position")).where(
        ServiceObservation.service_id == service_id, ServiceObservation.request_id.in_(ids),
    ).subquery()
    observation = aliased(ServiceObservation, ranked)
    applications = defaultdict(list)
    for row in db.scalars(select(observation).where(ranked.c.position <= 8).order_by(ranked.c.position)):
        applications[row.request_id].append(row)
    receipts = {row.request_id: row for row in db.scalars(select(WebIngressReceipt).where(
        WebIngressReceipt.service_id == service_id, WebIngressReceipt.request_id.in_(ids),
    ))}
    audits = {row.request_id: row for row in db.scalars(select(WebWafTransaction).where(
        WebWafTransaction.service_id == service_id, WebWafTransaction.request_id.in_(ids),
    ))}
    directories = {row.request_id: row for row in db.scalars(select(DirectoryPublication).where(
        DirectoryPublication.service_id == service_id, DirectoryPublication.request_id.in_(ids),
    ))}
    return [combine_request_evidence(
        request_id, applications[request_id], receipts.get(request_id), audits.get(request_id), directories.get(request_id),
    ) for request_id in ids]


def outcome(
    db: Session, service_id: str, request_id: UUID | None, observed_at: datetime | None,
    session_id: UUID, *, limited: bool,
) -> OutcomeEvidence:
    if request_id is None:
        return OutcomeEvidence(state="unrecorded", request_id=None, observed_at=None)
    application = application_rows(db, service_id, request_id)
    receipt = db.get(WebIngressReceipt, (service_id, request_id))
    statuses = {row.status_code for row in application}
    app_status = next(iter(statuses)) if len(statuses) == 1 else None
    routes = {row.route_group for row in application}
    state = "pending"
    if application and (app_status is None or any(row.session_id != session_id for row in application)):
        state = "conflict"
    elif app_status is not None and (app_status != 429 if limited else not 200 <= app_status <= 299):
        state = "conflict"
    elif receipt is not None and app_status is not None:
        state = "confirmed" if receipt.status_code == app_status else "conflict"
    return OutcomeEvidence(
        state=state, request_id=request_id, observed_at=observed_at, application_status=app_status,
        ingress_status=receipt.status_code if receipt else None,
        route_group=next(iter(routes)) if len(routes) == 1 else None,
    )


def audit_state(row: WebWafTransaction | None) -> LimitWafState:
    if row is None:
        return "missing"
    if row.interrupted:
        return "interrupted"
    if row.rule_ids:
        return "matched"
    return "no_match" if row.complete else "incomplete"


def approval_samples(db: Session, control: ServiceControl, approval: ApprovalEvidence) -> list[ApprovalSample]:
    """Resolve only the references frozen at approval against that service and session."""
    ids = list(dict.fromkeys(approval.evidence_request_ids))
    if not ids:
        return []
    anchor = db.get(ServiceObservation, control.evidence_observation_id)
    if anchor is None or (anchor.service_id, anchor.session_id) != (control.service_id, control.session_id):
        return [ApprovalSample(request_id=request_id) for request_id in reversed(ids)]

    if approval.method == "recent_session_successes":
        conditions = (ServiceObservation.status_code.between(200, 299),
                      ServiceObservation.handled_at <= control.approved_at)
    else:
        review = db.get(AnalysisRequest, control.review_id) if control.review_id else None
        if review is None or review.anchor_observation_id != anchor.observation_id or review.summary_at is None:
            return [ApprovalSample(request_id=request_id) for request_id in reversed(ids)]
        conditions = (ServiceObservation.status_code == 404, ServiceObservation.handled_at <= anchor.handled_at,
                      ServiceObservation.ingested_at <= review.summary_at)

    eligible = select(ServiceObservation).where(
        ServiceObservation.service_id == control.service_id,
        ServiceObservation.session_id == control.session_id,
        ServiceObservation.request_id.in_(ids),
        ServiceObservation.handled_at > approval.window_start,
        ServiceObservation.permission_decision.is_(None),
        ServiceObservation.profile_only.is_(False),
        *conditions,
    ).distinct(ServiceObservation.request_id).order_by(
        ServiceObservation.request_id, ServiceObservation.handled_at.desc(), ServiceObservation.observation_id,
    ).subquery()
    rows = db.execute(select(
        eligible.c.request_id, eligible.c.handled_at, eligible.c.status_code, eligible.c.route_group,
        WebIngressReceipt, WebWafTransaction,
    ).select_from(eligible).outerjoin(WebIngressReceipt, and_(
        WebIngressReceipt.service_id == eligible.c.service_id,
        WebIngressReceipt.request_id == eligible.c.request_id,
    )).outerjoin(WebWafTransaction, and_(
        WebWafTransaction.service_id == eligible.c.service_id,
        WebWafTransaction.request_id == eligible.c.request_id,
    )))
    samples = {request_id: ApprovalSample(
        request_id=request_id,
        is_anchor=request_id == anchor.request_id,
        application=ApplicationEvidence(
            status_code=status, handled_at=handled_at, trusted_session=True,
            route_group=route, permission_decision=None,
        ),
        ingress=ReceiptEvidence(status_code=receipt.status_code, returned_at=receipt.returned_at) if receipt else None,
        waf_state=audit_state(audit),
    ) for request_id, handled_at, status, route, receipt, audit in rows}
    # Both authorization paths save the newest references first.
    return [samples.get(request_id) or ApprovalSample(request_id=request_id) for request_id in reversed(ids)]


def control_behavior(db: Session, control: ServiceControl, window_start: datetime) -> ControlBehaviorEvidence:
    """Reconstruct operator context from retained observations before the fixed rule's approval."""
    in_window = (
        ServiceObservation.service_id == control.service_id,
        ServiceObservation.handled_at > window_start,
        ServiceObservation.handled_at <= control.approved_at,
    )
    observations = select(ServiceObservation).where(
        *in_window, ServiceObservation.session_id == control.session_id,
    ).order_by(ServiceObservation.handled_at.desc(), ServiceObservation.observation_id).limit(BEHAVIOR_ROW_LIMIT + 1).subquery()
    sample = aliased(ServiceObservation, observations)
    rows = list(db.execute(select(sample, WebWafTransaction).outerjoin(
        WebWafTransaction, and_(
            WebWafTransaction.service_id == sample.service_id,
            WebWafTransaction.request_id == sample.request_id,
        ),
    ).order_by(sample.handled_at.desc(), sample.observation_id)))
    truncated = len(rows) > BEHAVIOR_ROW_LIMIT
    requests = {}
    for observation, audit in rows[:BEHAVIOR_ROW_LIMIT]:
        requests.setdefault(observation.request_id, (observation, audit))

    retained = [observation for observation, _ in requests.values()]
    audits = [audit for _, audit in requests.values() if audit is not None]
    routes = Counter(row.route_group for row in retained if row.route_group is not None)
    unknown_routes = len(retained) - sum(routes.values())
    peer_sessions = peer_5xx_sessions = None
    if len(routes) == 1 and not unknown_routes and not truncated:
        route = next(iter(routes))
        peers = list(db.execute(select(ServiceObservation.session_id, ServiceObservation.status_code).where(
            *in_window,
            ServiceObservation.route_group == route,
            ServiceObservation.session_id.is_not(None),
            ServiceObservation.session_id != control.session_id,
        ).order_by(ServiceObservation.handled_at.desc(), ServiceObservation.observation_id).limit(BEHAVIOR_ROW_LIMIT + 1)))
        if len(peers) <= BEHAVIOR_ROW_LIMIT:
            peer_sessions = len({session_id for session_id, _ in peers})
            peer_5xx_sessions = len({session_id for session_id, status in peers if 500 <= status <= 599})
    return ControlBehaviorEvidence(
        request_count=len(retained), first_at=retained[-1].handled_at if retained else None,
        last_at=retained[0].handled_at if retained else None,
        status_counts=Counter(row.status_code for row in retained), route_counts=routes,
        unknown_route_count=unknown_routes,
        distinct_missing_resources=len({row.path_key for row in retained if row.status_code == 404 and row.path_key}),
        permission_checks=sum(row.permission_decision is not None for row in retained),
        permission_denials=sum(row.permission_decision not in (None, "allowed") for row in retained),
        waf_complete=sum(audit.complete for audit in audits), waf_matches=sum(bool(audit.rule_ids) for audit in audits),
        waf_interruptions=sum(audit.interrupted for audit in audits),
        peer_sessions=peer_sessions, peer_5xx_sessions=peer_5xx_sessions, truncated=truncated,
    )


def control_evidence(db: Session, control: ServiceControl) -> ControlEvidence:
    peer = db.get(ServiceObservation, control.comparison_observation_id) if control.comparison_observation_id else None
    approval = ApprovalEvidence.model_validate(control.approval_evidence) if control.approval_evidence else None
    audit = db.scalar(select(WebWafTransaction).where(
        WebWafTransaction.service_id == control.service_id,
        WebWafTransaction.request_id == control.first_limited_request_id,
    )) if control.first_limited_request_id else None
    return ControlEvidence(
        control_id=control.control_id, service_id=control.service_id, state=control.state,
        approved_at=control.approved_at, loaded_at=control.loaded_at,
        expires_at=control.expires_at, revoked_at=control.revoked_at, evidence_count=control.evidence_count,
        approval=approval,
        approval_samples=approval_samples(db, control, approval) if approval else [],
        behavior=control_behavior(db, control, approval.window_start)
        if approval and approval.method == "recent_session_successes" else None,
        review_id=control.review_id,
        first_limit_waf=audit_state(audit),
        first_limit=outcome(db, control.service_id, control.first_limited_request_id,
                            control.first_limited_at, control.session_id, limited=True),
        recovery=outcome(db, control.service_id, control.restored_request_id,
                         control.restored_at, control.session_id, limited=False),
        comparison=outcome(
            db, control.service_id, peer.request_id if peer else None, peer.handled_at if peer else None,
            peer.session_id if peer else control.session_id, limited=False,
        ),
    )


def review_evidence(db: Session, service_id: str, analysis_id: UUID) -> ReviewEvidence | None:
    job = db.get(AnalysisRequest, analysis_id)
    if job is None or job.anchor_observation_id is None:
        return None
    anchor = db.get(ServiceObservation, job.anchor_observation_id)
    if anchor is None or anchor.service_id != service_id:
        return None
    control = db.scalar(select(ServiceControl.control_id).where(
        ServiceControl.service_id == service_id, ServiceControl.review_id == analysis_id,
    ))
    fields = {key: FieldEvidence.model_validate(value) for key, value in (job.evidence_snapshot or {}).items()}
    ids = list(dict.fromkeys([anchor.request_id, *(request_id for field in fields.values()
                                                for request_id in field.request_ids)]))
    return ReviewEvidence(
        analysis_id=analysis_id, anchor_request_id=anchor.request_id, snapshot_at=job.summary_at,
        summary_hash=job.summary_hash, fields=fields or None, status=job.status,
        values={key: (job.request_payload or {}).get(key) for key in fields},
        requests=review_requests(db, service_id, ids[:REVIEW_EVIDENCE_LIMIT]), referenced_requests=len(ids),
        recommendation=(job.response or {}).get("action"), decision_action=job.decision_action,
        validation_result=job.failure_reason or (
            "approved" if control else "monitor_only" if job.decision_action == "monitor" else None
        ),
        decided_at=job.decided_at, control_id=control,
    )


def register_comparison(db: Session, service_id: str, control_id: UUID, request_id: UUID) -> ServiceControl:
    """Bind an operator-selected normal request after verifying both evidence sources."""
    with db.begin():
        control = db.scalar(select(ServiceControl).where(
            ServiceControl.service_id == service_id, ServiceControl.control_id == control_id,
        ).with_for_update())
        if control is None or control.first_limited_at is None:
            raise ValueError("The subject has no recorded limit")
        if outcome(db, service_id, control.first_limited_request_id, control.first_limited_at,
                   control.session_id, limited=True).state != "confirmed":
            raise ValueError("The subject's ingress and application 429 are not both verified")
        rows = application_rows(db, service_id, request_id)
        end = min(control.expires_at, control.revoked_at or control.expires_at)
        if not rows:
            raise ValueError("No application observation for the comparison request")
        peer = rows[0]
        if peer.session_id is None or peer.session_id == control.session_id or not (
            control.first_limited_at <= peer.handled_at < end
        ):
            raise ValueError("Comparison must be a distinct trusted session during the limit")
        if outcome(db, service_id, request_id, peer.handled_at, peer.session_id, limited=False).state != "confirmed":
            raise ValueError("Comparison requires matching successful ingress and application responses")
        subject_routes = {
            row.route_group for row in application_rows(db, service_id, control.first_limited_request_id)
        }
        if peer.route_group is None or subject_routes != {peer.route_group}:
            raise ValueError("Comparison requires a confirmed matching route group")
        concurrent = db.scalar(select(ServiceControl.control_id).where(
            ServiceControl.service_id == service_id,
            ServiceControl.session_id == peer.session_id,
            ServiceControl.approved_at <= peer.handled_at,
            ServiceControl.expires_at > peer.handled_at,
            or_(ServiceControl.revoked_at.is_(None), ServiceControl.revoked_at > peer.handled_at),
        ).limit(1))
        if concurrent is not None:
            raise ValueError("Comparison session had a control during the request")
        if control.comparison_observation_id not in (None, peer.observation_id):
            raise ValueError("This control already has a different comparison")
        if control.comparison_observation_id is None:
            control.comparison_observation_id = peer.observation_id
            control.comparison_registered_at = datetime.now(timezone.utc)
        return control
