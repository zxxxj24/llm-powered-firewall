from __future__ import annotations

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from backend.api.deps import DbSession
from backend.models.policy import PolicyEnforcement
from backend.policy.service import (
    get_policy,
    list_policies,
    request_revoke,
    submit_policy,
)
from backend.schemas.policy import (
    PolicyCreate,
    PolicyEnforcementListResponse,
    PolicyEnforcementRead,
    PolicyListResponse,
    PolicyRead,
)

router = APIRouter(prefix="/policies", tags=["policies"])


@router.post("", response_model=PolicyRead, status_code=201, summary="Create a policy")
def create_policy(payload: PolicyCreate, db: DbSession) -> PolicyRead:
    # An explicit operator request is the authorisation: intake -> validate ->
    # approve.  The executor still has to apply it and report enforcement.
    policy = submit_policy(
        db,
        payload,
        source="api",
        created_by="api",
        auto_approve=True,
    )
    return PolicyRead.model_validate(policy)


@router.get("", response_model=PolicyListResponse, summary="List policies")
def list_policy_records(
    db: DbSession,
    state: str | None = Query(default=None, max_length=24),
    source: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> PolicyListResponse:
    rows, total = list_policies(db, state=state, source=source, limit=limit, offset=offset)
    return PolicyListResponse(
        items=[PolicyRead.model_validate(row) for row in rows],
        total=total,
    )


@router.get("/{policy_id}", response_model=PolicyRead, summary="Get one policy")
def get_policy_record(policy_id: str, db: DbSession) -> PolicyRead:
    return PolicyRead.model_validate(get_policy(db, policy_id))


@router.post(
    "/{policy_id}/revoke",
    response_model=PolicyRead,
    summary="Request revocation of a policy",
)
def revoke_policy(policy_id: str, db: DbSession) -> PolicyRead:
    return PolicyRead.model_validate(request_revoke(db, policy_id))


@router.get(
    "/{policy_id}/enforcements",
    response_model=PolicyEnforcementListResponse,
    summary="List enforcement attempts for a policy",
)
def list_enforcements(policy_id: str, db: DbSession) -> PolicyEnforcementListResponse:
    policy = get_policy(db, policy_id)
    total = (
        db.scalar(
            select(func.count())
            .select_from(PolicyEnforcement)
            .where(PolicyEnforcement.policy_id == policy.policy_id)
        )
        or 0
    )
    rows = db.scalars(
        select(PolicyEnforcement)
        .where(PolicyEnforcement.policy_id == policy.policy_id)
        .order_by(PolicyEnforcement.created_at.desc())
    ).all()
    return PolicyEnforcementListResponse(
        items=[PolicyEnforcementRead.model_validate(row) for row in rows],
        total=int(total),
    )
