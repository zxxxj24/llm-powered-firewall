"""Policy-centre operations shared by the API and the host-side executor.

The service only records decisions and their intended selector.  It never
claims that a policy has taken effect; the executor must write an
``applied`` enforcement row and an independent observation must confirm the
traffic effect.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from sqlalchemy import func, select

from backend.core.config import get_settings
from backend.core.exceptions import AppError
from backend.models.policy import Policy, PolicyEnforcement
from backend.schemas.policy import PolicyCreate

POLICY_SOURCES = {"api", "zeek", "suricata", "coraza", "llm", "manual", "system"}

# Only ``approved`` may be handed to an executor.  ``proposed``/``pending``/
# ``validated`` are policy-centre internal states and stay invisible to the
# data plane, so a proposal cannot become a block merely by existing.
EXECUTABLE_STATE = "approved"

# States from which revocation may be requested.  Anything earlier than
# ``approved`` has not reached the data plane yet.
REVOCABLE_STATES = {"proposed", "pending", "validated", "approved", "active", "failed"}

# Auto-authorisation threshold for an LLM-proposed block.  Deliberately separate
# from the event-confidence thresholds in ``confidence.py``: this number is
# compared against ``llm_confidence`` only, and never feeds event routing.
LLM_AUTO_APPROVE_CONFIDENCE = 0.90
LLM_AUTO_APPROVE_VERDICTS = {"malicious"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    result = []
    for item in get_settings().policy_whitelist.split(","):
        text = item.strip()
        if not text:
            continue
        try:
            result.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return result


def whitelist_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parsed ``POLICY_WHITELIST`` networks.

    An empty list means *no address is protected*: every block would be allowed.
    Callers that start the service should treat that as a misconfiguration.
    """
    return _networks()


def is_whitelisted(value: str, extra_networks: list[str] | None = None) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    candidates = list(_networks())
    for item in extra_networks or []:
        try:
            candidates.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return any(address in network for network in candidates)


def _validate_selector(selector: dict) -> dict:
    src = selector.get("src_ip")
    if not src:
        raise AppError("selector.src_ip is required", code="invalid_policy_selector")
    normalized = dict(selector)
    try:
        normalized["src_ip"] = str(ipaddress.ip_address(str(src)))
    except ValueError as exc:
        raise AppError("selector.src_ip must be a valid IP", code="invalid_policy_selector") from exc
    dst = normalized.get("dst_ip")
    if dst:
        try:
            normalized["dst_ip"] = str(ipaddress.ip_address(str(dst)))
        except ValueError as exc:
            raise AppError("selector.dst_ip must be a valid IP", code="invalid_policy_selector") from exc
    return normalized


def create_policy(
    db,
    payload: PolicyCreate,
    *,
    source: str = "api",
    created_by: str = "api",
    evidence_event_id: str | None = None,
    dedupe_key: str | None = None,
    extra_whitelist: list[str] | None = None,
) -> Policy:
    if source not in POLICY_SOURCES:
        raise AppError(f"Unsupported policy source: {source}", code="invalid_policy_source")
    settings = get_settings()
    if payload.ttl_seconds > settings.policy_max_ttl_seconds:
        raise AppError(
            f"ttl_seconds exceeds policy maximum {settings.policy_max_ttl_seconds}",
            code="invalid_policy_ttl",
        )
    selector = _validate_selector(payload.selector.model_dump())
    if payload.action == "block":
        if (
            selector.get("dst_ip") is not None
            or selector.get("dst_port") is not None
            or selector.get("protocol") != "any"
        ):
            raise AppError(
                "v1 Suricata-dataset enforcement supports source-IP blocking only; "
                "dst_ip/dst_port/protocol-scoped policies are not implemented",
                code="policy_scope_not_supported",
                status_code=422,
            )
        if selector.get("direction") not in (None, "both"):
            raise AppError(
                "v1 nftables ingestion covers both bridge directions; "
                "direction-scoped blocking is not implemented",
                code="policy_scope_not_supported",
                status_code=422,
            )
    if payload.action == "block" and is_whitelisted(selector["src_ip"], extra_whitelist):
        raise AppError(
            "Refusing to block a whitelisted address",
            code="policy_whitelisted",
            status_code=409,
        )
    if dedupe_key:
        existing = db.scalar(
            select(Policy).where(
                Policy.dedupe_key == dedupe_key,
                Policy.state.in_(
                    ["proposed", "pending", "validated", "approved", "active", "revoke_requested"]
                ),
            )
        )
        if existing is not None:
            return existing

    policy = Policy(
        policy_id=uuid4(),
        name=payload.name[:128],
        source=source,
        action=payload.action,
        state="pending",
        selector=selector,
        ttl_seconds=payload.ttl_seconds,
        priority=payload.priority,
        enabled=True,
        reason=payload.reason,
        confidence=payload.confidence,
        created_by=created_by[:64],
        evidence_event_id=evidence_event_id,
        dedupe_key=dedupe_key,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return policy


def validate_policy(db, policy: Policy, *, extra_whitelist: list[str] | None = None) -> Policy:
    """Move ``pending -> validated`` after re-running the safety checks.

    Re-validation is deliberate: a row may have been stored before a whitelist
    or scope change, so the checks run again at promotion time instead of being
    trusted from intake.
    """
    if policy.state in {"validated", "approved", "active"}:
        return policy
    if policy.state != "pending":
        raise AppError(
            f"Policy in state {policy.state!r} cannot be validated",
            code="policy_not_validatable",
            status_code=409,
        )
    settings = get_settings()
    selector = policy.selector or {}
    src = selector.get("src_ip")
    if not src:
        raise AppError("selector.src_ip is required", code="invalid_policy_selector")
    if not 1 <= int(policy.ttl_seconds) <= settings.policy_max_ttl_seconds:
        raise AppError(
            f"ttl_seconds must be within 1..{settings.policy_max_ttl_seconds}",
            code="invalid_policy_ttl",
        )
    if policy.action == "block":
        if (
            selector.get("dst_ip") is not None
            or selector.get("dst_port") is not None
            or selector.get("protocol") != "any"
        ):
            raise AppError(
                "v1 Suricata-dataset enforcement supports source-IP blocking only; "
                "dst_ip/dst_port/protocol-scoped policies are not implemented",
                code="policy_scope_not_supported",
                status_code=422,
            )
        if is_whitelisted(str(src), extra_whitelist):
            raise AppError(
                "Refusing to block a whitelisted address",
                code="policy_whitelisted",
                status_code=409,
            )
    policy.state = "validated"
    db.commit()
    db.refresh(policy)
    return policy


def approve_policy(db, policy: Policy) -> Policy:
    """Move ``validated -> approved``.

    This is the only gate an executor may consume.  ``pending`` and
    ``validated`` are refused so a proposal cannot reach the data plane by
    skipping the authorisation step.
    """
    if policy.state == "approved":
        return policy
    if policy.state != "validated":
        raise AppError(
            f"Policy in state {policy.state!r} cannot be approved; validate it first",
            code="policy_not_approvable",
            status_code=409,
        )
    policy.state = "approved"
    db.commit()
    db.refresh(policy)
    return policy


def submit_policy(
    db,
    payload: PolicyCreate,
    *,
    source: str = "api",
    created_by: str = "api",
    evidence_event_id: str | None = None,
    dedupe_key: str | None = None,
    extra_whitelist: list[str] | None = None,
    auto_approve: bool = True,
) -> Policy:
    """Intake -> validate -> (maybe) approve.

    Never executes anything: the executor still has to pick the row up from
    ``approved_policies()`` and report an ``applied`` enforcement.
    """
    policy = create_policy(
        db,
        payload,
        source=source,
        created_by=created_by,
        evidence_event_id=evidence_event_id,
        dedupe_key=dedupe_key,
        extra_whitelist=extra_whitelist,
    )
    policy = validate_policy(db, policy, extra_whitelist=extra_whitelist)
    if auto_approve:
        policy = approve_policy(db, policy)
    return policy


def get_policy(db, policy_id: str | UUID) -> Policy:
    try:
        parsed = UUID(str(policy_id))
    except ValueError as exc:
        raise AppError("Invalid policy id", status_code=400, code="invalid_policy_id") from exc
    policy = db.get(Policy, parsed)
    if policy is None:
        raise AppError("Policy not found", status_code=404, code="policy_not_found")
    return policy


def list_policies(
    db,
    *,
    state: str | None = None,
    source: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[Policy], int]:
    filters = []
    if state:
        filters.append(Policy.state == state)
    if source:
        filters.append(Policy.source == source)
    total = db.scalar(select(func.count()).select_from(Policy).where(*filters)) or 0
    rows = db.scalars(
        select(Policy)
        .where(*filters)
        .order_by(Policy.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    return list(rows), int(total)


def request_revoke(db, policy_id: str | UUID) -> Policy:
    policy = get_policy(db, policy_id)
    if policy.state == "revoked":
        return policy
    if policy.state not in REVOCABLE_STATES:
        raise AppError(
            f"Policy in state {policy.state!r} cannot be revoked",
            code="policy_not_revocable",
            status_code=409,
        )
    policy.state = "revoke_requested"
    policy.revoked_at = _now()
    db.commit()
    db.refresh(policy)
    return policy


def record_enforcement(
    db,
    policy: Policy,
    *,
    executor: str,
    target: str,
    state: str,
    result: dict | None = None,
    error_message: str | None = None,
    applied_at: datetime | None = None,
    expires_at: datetime | None = None,
    revoked_at: datetime | None = None,
    attempts: int = 1,
) -> PolicyEnforcement:
    row = PolicyEnforcement(
        enforcement_id=uuid4(),
        policy_id=policy.policy_id,
        executor=executor,
        target=target[:256],
        state=state,
        applied_at=applied_at,
        expires_at=expires_at,
        revoked_at=revoked_at,
        result=result,
        error_message=error_message,
        attempts=attempts,
    )
    db.add(row)
    return row


def mark_applied(
    db,
    policy: Policy,
    *,
    executor: str,
    target: str,
    result: dict | None = None,
    applied_at: datetime | None = None,
    ttl_seconds: int | None = None,
) -> PolicyEnforcement:
    if policy.state != EXECUTABLE_STATE:
        raise AppError(
            f"Policy {policy.policy_id} is {policy.state!r}; only approved policies "
            "may be sent to an executor",
            code="policy_not_approved",
            status_code=409,
        )
    now = applied_at or _now()
    ttl = int(ttl_seconds if ttl_seconds is not None else policy.ttl_seconds)
    policy.state = "active"
    policy.expires_at = now + timedelta(seconds=max(1, ttl))
    policy.last_error = None
    enforcement = record_enforcement(
        db,
        policy,
        executor=executor,
        target=target,
        state="applied",
        result=result,
        applied_at=now,
        expires_at=policy.expires_at,
    )
    db.commit()
    db.refresh(policy)
    db.refresh(enforcement)
    return enforcement


def mark_failed(
    db,
    policy: Policy,
    *,
    executor: str,
    target: str,
    error_message: str,
    result: dict | None = None,
) -> PolicyEnforcement:
    policy.state = "failed"
    policy.last_error = error_message[:4000]
    enforcement = record_enforcement(
        db,
        policy,
        executor=executor,
        target=target,
        state="failed",
        result=result,
        error_message=error_message[:4000],
    )
    db.commit()
    db.refresh(policy)
    db.refresh(enforcement)
    return enforcement


def mark_revoked(
    db,
    policy: Policy,
    *,
    executor: str,
    target: str,
    result: dict | None = None,
) -> PolicyEnforcement:
    now = _now()
    policy.state = "revoked"
    policy.revoked_at = policy.revoked_at or now
    enforcement = record_enforcement(
        db,
        policy,
        executor=executor,
        target=target,
        state="revoked",
        result=result,
        revoked_at=now,
    )
    db.commit()
    db.refresh(policy)
    db.refresh(enforcement)
    return enforcement


def mark_expired(db, policy: Policy) -> None:
    policy.state = "expired"
    db.commit()


def approved_policies(db, limit: int = 20) -> list[Policy]:
    """Policies an executor is allowed to consume: ``approved`` only.

    ``pending`` and ``validated`` rows are intentionally never returned here.
    """
    return list(
        db.scalars(
            select(Policy)
            .where(Policy.state == EXECUTABLE_STATE, Policy.enabled.is_(True))
            .order_by(Policy.created_at.asc())
            .limit(limit)
        ).all()
    )


def pending_policies(db, limit: int = 20) -> list[Policy]:
    """Deprecated: policy-centre intake view, never an executor feed.

    Kept so operators can inspect unvalidated proposals.  Executors must call
    :func:`approved_policies` instead.
    """
    return list(
        db.scalars(
            select(Policy)
            .where(Policy.state == "pending", Policy.enabled.is_(True))
            .order_by(Policy.created_at.asc())
            .limit(limit)
        ).all()
    )


def revoke_requested_policies(db, limit: int = 20) -> list[Policy]:
    return list(
        db.scalars(
            select(Policy)
            .where(Policy.state == "revoke_requested")
            .order_by(Policy.created_at.asc())
            .limit(limit)
        ).all()
    )


def expired_active_policies(db, limit: int = 50) -> list[Policy]:
    return list(
        db.scalars(
            select(Policy)
            .where(
                Policy.state == "active",
                Policy.expires_at.is_not(None),
                Policy.expires_at <= _now(),
            )
            .limit(limit)
        ).all()
    )
