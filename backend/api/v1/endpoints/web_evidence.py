from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Query, Response
from sqlalchemy import and_, select

from backend.api.deps import DbSession
from backend.core.config import get_settings
from backend.core.exceptions import AppError
from backend.models.service_control import ServiceControl
from backend.models.web_governance import WebException
from backend.models.web_waf import WebIngressReceipt, WebWafTransaction
from backend.policy.web_evidence import control_evidence, request_evidence, review_evidence
from backend.policy.web_governance import revoke_exception
from backend.realtime.web_waf import read_operator_http_audit
from backend.schemas.web_evidence import (
    ControlEvidence, ControlEvidenceRow, RequestEvidence, ReviewEvidence, WafRejectionRow,
)
from backend.schemas.web_governance import WebExceptionRead

router = APIRouter(prefix="/web-evidence", tags=["web-evidence"])


def service_scope() -> str:
    service_id = get_settings().service_control_service_id
    if not service_id:
        raise AppError("No protected service is configured", code="protected_service_unconfigured", status_code=404)
    return service_id


@router.get("/controls", response_model=list[ControlEvidenceRow])
def controls(db: DbSession, limit: int = Query(default=20, ge=1, le=50)):
    rows = db.execute(select(
        ServiceControl.control_id, ServiceControl.state, ServiceControl.approved_at, ServiceControl.review_id,
    ).where(ServiceControl.service_id == service_scope())
      .order_by(ServiceControl.approved_at.desc(), ServiceControl.control_id).limit(limit))
    return [ControlEvidenceRow(**row._mapping) for row in rows]


@router.get("/controls/{control_id}", response_model=ControlEvidence)
def get_control(control_id: UUID, db: DbSession):
    control = db.scalar(select(ServiceControl).where(
        ServiceControl.control_id == control_id, ServiceControl.service_id == service_scope(),
    ))
    if control is None:
        raise AppError("Control evidence not found", code="control_evidence_not_found", status_code=404)
    return control_evidence(db, control)


@router.get("/reviews/{analysis_id}", response_model=ReviewEvidence)
def get_review(analysis_id: UUID, db: DbSession):
    evidence = review_evidence(db, service_scope(), analysis_id)
    if evidence is None:
        raise AppError("Review evidence not found", code="review_evidence_not_found", status_code=404)
    return evidence


@router.get("/requests/{request_id}", response_model=RequestEvidence)
def get_request(request_id: UUID, db: DbSession, response: Response):
    evidence = request_evidence(db, service_scope(), request_id)
    if evidence is None:
        raise AppError("Request evidence not found", code="request_evidence_not_found", status_code=404)
    audit_path = get_settings().web_operator_audit_path
    evidence.operator_audit_status = "disabled"
    if audit_path:
        response.headers["Cache-Control"] = "no-store"
        evidence.operator_audit_status = "unavailable"
        if evidence.waf:
            evidence.operator_http_audit = read_operator_http_audit(
                audit_path, request_id, evidence.waf.coraza_transaction_id, evidence.waf.observed_at,
            )
            if evidence.operator_http_audit is not None:
                evidence.operator_audit_status = "available"
    return evidence


@router.get("/exceptions", response_model=list[WebExceptionRead])
def exceptions(db: DbSession, active: bool = Query(default=True)):
    now = datetime.now(timezone.utc)
    query = select(WebException).where(WebException.service_id == service_scope())
    if active:
        query = query.where(WebException.expires_at > now, WebException.revoked_at.is_(None))
    rows = db.scalars(
        query.order_by(WebException.created_at.desc(), WebException.exception_id).limit(100)
    )
    return [WebExceptionRead.model_validate(row) for row in rows]


@router.post("/exceptions/{exception_id}/revoke", response_model=WebExceptionRead)
def revoke(exception_id: UUID, db: DbSession):
    now = datetime.now(timezone.utc)
    with db.begin():
        exception = revoke_exception(db, service_scope(), exception_id, now)
        if exception is None:
            raise AppError("Exception not found or already revoked", code="exception_not_found", status_code=404)
        result = WebExceptionRead.model_validate(exception)
    return result


@router.get("/waf-rejections", response_model=list[WafRejectionRow])
def waf_rejections(db: DbSession, limit: int = Query(default=20, ge=1, le=50)):
    rows = db.execute(select(WebWafTransaction, WebIngressReceipt.status_code).outerjoin(
        WebIngressReceipt, and_(
            WebIngressReceipt.service_id == WebWafTransaction.service_id,
            WebIngressReceipt.request_id == WebWafTransaction.request_id,
        ),
    ).where(WebWafTransaction.service_id == service_scope(), WebWafTransaction.interrupted.is_(True))
        .order_by(WebWafTransaction.observed_at.desc(), WebWafTransaction.coraza_transaction_id).limit(limit))
    return [WafRejectionRow(
        coraza_transaction_id=audit.coraza_transaction_id, observed_at=audit.observed_at,
        request_id=audit.request_id, complete=audit.complete, interrupted=audit.interrupted,
        rule_ids=audit.rule_ids, ingress_status=status,
    ) for audit, status in rows]
