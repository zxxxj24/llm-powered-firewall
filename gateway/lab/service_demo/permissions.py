"""Authorization fixtures for the isolated service. Each session has its own grant state."""

import hmac
from datetime import datetime, timedelta, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from service_guard.guard import log
from service_guard.identity import COOKIE_NAME, SESSION_TTL, issue

router = APIRouter(prefix="/lab/permissions")
FIXTURE_RESOURCES = {
    **{f"expired-{suffix}": "share" for suffix in "abc"},
    **{f"revocable-{suffix}": "grant" for suffix in "abc"},
    **{f"private-{suffix}": "restricted" for suffix in "abc"},
    "owned": "owned",
}


def account_key(session_id: UUID) -> str:
    return f"lab-grants:{session_id}"


async def fixture_account(request: Request):
    guard = request.app.state.guard
    session_id = request.state.session_id
    if guard is None or session_id is None:
        raise HTTPException(status_code=401)
    key = account_key(session_id)
    account = await guard.redis.hgetall(key)
    if not account:
        raise HTTPException(status_code=401)
    return guard, session_id, key, account


@router.post("/session")
async def create_permission_session(request: Request, response: Response):
    guard = request.app.state.guard
    if guard is None:
        raise HTTPException(status_code=404)
    session_id, cookie = issue(request.app.state.session_secret)
    key = account_key(session_id)
    expired_at = datetime.now(timezone.utc) - timedelta(hours=1)
    async with guard.redis.pipeline() as pipe:
        pipe.hset(key, mapping={"owner": str(session_id), "share_expires": expired_at.timestamp()})
        pipe.expire(key, SESSION_TTL)
        await pipe.execute()
    response.set_cookie(COOKIE_NAME, cookie, max_age=SESSION_TTL, httponly=True, samesite="strict")
    return {"ready": True}


@router.post("/revoke")
async def revoke_fixture_grant(request: Request, x_request_id: Annotated[UUID, Header()]):
    guard, session_id, key, _ = await fixture_account(request)
    await guard.redis.set(f"{key}:revoked", "1", ex=SESSION_TTL)
    log("permission_fixture_revoked", request_id=x_request_id, session_id=session_id)
    return Response(status_code=204)


@router.get("/items/{name}")
async def read_fixture(
    name: str, request: Request, background: BackgroundTasks, x_request_id: Annotated[UUID, Header()],
):
    guard, session_id, key, account = await fixture_account(request)
    scope = FIXTURE_RESOURCES.get(name)
    if scope is None:
        raise HTTPException(status_code=404)
    handled_at = datetime.now(timezone.utc)
    if scope == "owned" and account[b"owner"].decode() == str(session_id):
        decision = "allowed"
    elif scope == "share":
        decision = "allowed" if handled_at.timestamp() < float(account[b"share_expires"]) else "expired_share"
    elif scope == "grant":
        decision = "revoked_grant" if await guard.redis.exists(f"{key}:revoked") else "allowed"
    else:
        decision = "denied"
    status = 200 if decision == "allowed" else 403
    log("permission_handled", request_id=x_request_id, session_id=session_id, status=status,
        decision=decision)
    key = hmac.digest(request.app.state.session_secret, f"permission:{name}".encode(), "sha256").hex()
    background.add_task(
        guard.observe, session_id, x_request_id, handled_at, status, key, decision, route_group="protected-items",
    )
    body = {"result": "available"} if status == 200 else {"detail": "Access denied"}
    return JSONResponse(body, status_code=status, background=background, headers={"Cache-Control": "no-store"})
