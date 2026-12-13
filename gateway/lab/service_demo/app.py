"""Private FastAPI target for the Coraza Lab."""

import asyncio
import hmac
import os
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path
from secrets import token_bytes
from typing import Annotated
from uuid import UUID

import httpx
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from redis.asyncio import Redis
from starlette.background import BackgroundTask

from service_guard.guard import ServiceGuard, log
from service_guard.identity import COOKIE_NAME, SESSION_TTL, issue, verify


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.guard = None
    policy_url = os.environ.get("SERVICE_CONTROL_API_URL")
    if not policy_url:
        yield
        return
    service_id = os.environ["SERVICE_CONTROL_SERVICE_ID"]
    token = Path(os.environ["SERVICE_CONTROL_TOKEN_FILE"]).read_text(encoding="utf-8").strip()
    app.state.session_secret = token_bytes(32)
    async with (
        httpx.AsyncClient(
            base_url=policy_url, headers={"Authorization": f"Bearer {token}"}, timeout=0.8, trust_env=False
        ) as api,
        Redis.from_url(os.environ["WEB_REDIS_URL"], socket_timeout=0.25, socket_connect_timeout=0.25) as redis,
    ):
        guard = ServiceGuard(service_id, api, redis)
        app.state.guard = guard
        refresh = asyncio.create_task(guard.refresh_loop())
        try:
            yield
        finally:
            refresh.cancel()
            with suppress(asyncio.CancelledError):
                await refresh


app = FastAPI(openapi_url=None, lifespan=lifespan)


@app.middleware("http")
async def guard_probe(request: Request, call_next):
    is_probe = request.url.path == "/probe"
    if not is_probe and not request.url.path.startswith("/lab/resource/"):
        return await call_next(request)
    request_id = request.headers.get("X-Request-ID")
    log("probe_received" if is_probe else "resource_received", request_id=request_id)
    request.state.session_id = None
    guard = app.state.guard
    if guard is not None:
        cookie = request.cookies.get(COOKIE_NAME)
        if cookie:
            session_id = verify(app.state.session_secret, cookie)
            request.state.session_id = session_id
            if session_id is None:
                log("guard_degraded", reason="invalid_session", request_id=request_id)
            else:
                limited = await guard.limit(session_id, request_id)
                if limited:
                    delay, control_id = limited
                    background = None
                    try:
                        parsed_id = UUID(request_id or "")
                    except ValueError:
                        pass
                    else:
                        background = BackgroundTask(
                            guard.report_hit, control_id, session_id, parsed_id, datetime.now(timezone.utc)
                        )
                    return JSONResponse(
                        {"detail": "Too Many Requests"}, status_code=429,
                        headers={"Retry-After": str(delay)}, background=background,
                    )
    return await call_next(request)


@app.get("/healthz")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/probe")
async def probe(
    request: Request, background: BackgroundTasks, x_request_id: Annotated[UUID, Header()]
) -> dict[str, str]:
    session_id = request.state.session_id
    handled_at = datetime.now(timezone.utc)
    log("probe_handled", request_id=x_request_id, session_id=session_id, handled_at=handled_at)
    if session_id is not None:
        background.add_task(app.state.guard.observe, session_id, x_request_id, handled_at)
    return {"request_id": str(x_request_id)}


@app.get("/lab/resource/{name}", status_code=404)
async def resource_not_found(
    request: Request, background: BackgroundTasks, x_request_id: Annotated[UUID, Header()]
) -> dict[str, str]:
    session_id = request.state.session_id
    handled_at = datetime.now(timezone.utc)
    log("resource_handled", request_id=x_request_id, session_id=session_id, status=404)
    guard = app.state.guard
    if guard is not None:
        path_key = hmac.digest(app.state.session_secret, request.url.path.encode(), "sha256").hex()
        background.add_task(guard.observe, session_id, x_request_id, handled_at, 404, path_key)
    return {"request_id": str(x_request_id)}


@app.post("/lab/session")
def create_lab_session(response: Response) -> dict[str, str]:
    if app.state.guard is None:
        raise HTTPException(status_code=404)
    session_id, cookie = issue(app.state.session_secret)
    response.set_cookie(COOKIE_NAME, cookie, max_age=SESSION_TTL, httponly=True, samesite="strict")
    return {"session_id": str(session_id)}
