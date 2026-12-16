"""Private FastAPI target for the Coraza Lab."""

import asyncio
import hmac
import os
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path
from secrets import token_bytes
from typing import Annotated
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from redis.asyncio import Redis

from permissions import router as permission_router
from service_guard.guard import ServiceGuard, log
from service_guard.identity import COOKIE_NAME, SESSION_TTL, issue, verify

DIRECTORY_VERSION = "lab-directory-v1"
DIRECTORY_LINKS = ("/lab/resource/a", "/lab/resource/b", "/lab/resource/c", "/lab/resource/d", "/probe")
RETIRED_RESOURCES = frozenset({"/lab/resource/a", "/lab/resource/b", "/lab/resource/c", "/lab/resource/d"})
PROFILE_ROUTES = ("catalog", "reports")


def link_key(path: str) -> str:
    return hmac.digest(app.state.session_secret, path.encode(), "sha256").hex()


def referrer_kind(request: Request) -> str:
    raw = request.headers.get("referer")
    if not raw:
        return "none"
    host = (urlsplit(raw).hostname or "").lower()
    if not host:
        return "none"
    own = (request.headers.get("host") or request.url.hostname or "").split(":", 1)[0].lower()
    return "internal" if host in {own, "localhost", "127.0.0.1", "::1"} else "external"


def automation_kind(request: Request) -> str | None:
    value = (request.headers.get("x-lab-automation") or "").strip()
    return value if value in {"health_check", "monitor", "integration_test"} else None


def resource_units(request: Request) -> int | None:
    raw = (request.headers.get("x-lab-resource-units") or "").strip()
    if not raw:
        return None
    try:
        return min(max(int(raw), 0), 1_000_000)
    except ValueError:
        return None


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
app.include_router(permission_router)


@app.middleware("http")
async def guard_probe(request: Request, call_next):
    path = request.url.path
    route_group = None
    if path == "/lab/directory":
        event, route_group = "directory_received", "directory"
    elif path == "/probe":
        event, route_group = "probe_received", "probe"
    elif path.startswith("/lab/resource/"):
        event, route_group = "resource_received", "resources"
    elif path.startswith("/lab/permissions/"):
        event = "permission_request_received"
        if path.startswith("/lab/permissions/items/"):
            route_group = "protected-items"
    elif path.startswith("/lab/profile/"):
        event = "profile_request_received"
        name = path.removeprefix("/lab/profile/")
        if name in PROFILE_ROUTES:
            route_group = name
    else:
        return await call_next(request)
    request_id = request.headers.get("X-Request-ID")
    log(event, request_id=request_id)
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
                        observed_at = datetime.now(timezone.utc)
                        background = BackgroundTasks()
                        background.add_task(guard.report_hit, control_id, session_id, parsed_id, observed_at)
                        if route_group is not None:
                            background.add_task(
                                guard.observe, session_id, parsed_id, observed_at, 429,
                                route_group=route_group, profile_only=True,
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
    if app.state.guard is not None:
        background.add_task(
            app.state.guard.observe, session_id, x_request_id, handled_at, route_group="probe",
            automation_kind=automation_kind(request), resource_units=resource_units(request),
        )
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
        path = request.url.path
        background.add_task(
            guard.observe, session_id, x_request_id, handled_at, 404, link_key(path), route_group="resources",
            missing_resource_state="retired" if path in RETIRED_RESOURCES else "unlisted",
            referrer_kind=referrer_kind(request),
            automation_kind=automation_kind(request),
        )
    return {"request_id": str(x_request_id)}


@app.get("/lab/directory", response_class=HTMLResponse)
async def directory(
    request: Request, background: BackgroundTasks, x_request_id: Annotated[UUID, Header()]
) -> HTMLResponse:
    session_id = request.state.session_id
    served_at = datetime.now(timezone.utc)
    links = "".join(f'<li><a href="{path}">{path.rsplit("/", 1)[-1]}</a></li>' for path in DIRECTORY_LINKS)
    log("directory_handled", request_id=x_request_id, session_id=session_id,
        directory_version=DIRECTORY_VERSION, links=len(DIRECTORY_LINKS))
    guard = app.state.guard
    if guard is not None and session_id is not None:
        background.add_task(
            guard.publish_directory, session_id, x_request_id, served_at,
            DIRECTORY_VERSION, [link_key(path) for path in DIRECTORY_LINKS],
        )
    if guard is not None:
        background.add_task(
            guard.observe, session_id, x_request_id, served_at, route_group="directory", profile_only=True,
        )
    return HTMLResponse(
        f'<!doctype html><html lang="en"><meta charset="utf-8"><title>Resource directory</title>'
        f'<h1>Resource directory</h1><ul>{links}</ul></html>',
        background=background, headers={"Cache-Control": "private, no-store"},
    )


@app.get("/lab/profile/{name}")
async def profiled_resource(
    name: str, request: Request, background: BackgroundTasks, x_request_id: Annotated[UUID, Header()],
) -> JSONResponse:
    guard = app.state.guard
    if guard is None or name not in PROFILE_ROUTES:
        raise HTTPException(status_code=404)
    degraded = name == "reports" and await guard.redis.exists("web-lab:profile-reports-degraded")
    status = 503 if degraded else 200
    session_id = request.state.session_id
    handled_at = datetime.now(timezone.utc)
    log("profile_handled", request_id=x_request_id, session_id=session_id, route_group=name, status=status)
    background.add_task(
        guard.observe, session_id, x_request_id, handled_at, status, route_group=name, profile_only=True,
    )
    return JSONResponse({"status": "unavailable" if degraded else "ok"}, status_code=status, background=background)


@app.post("/lab/session")
def create_lab_session(response: Response) -> dict[str, str]:
    if app.state.guard is None:
        raise HTTPException(status_code=404)
    session_id, cookie = issue(app.state.session_secret)
    response.set_cookie(COOKIE_NAME, cookie, max_age=SESSION_TTL, httponly=True, samesite="strict")
    return {"session_id": str(session_id)}
