"""Load service controls off the request path and enforce them locally."""

import asyncio
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID, uuid4

import httpx
from redis.asyncio import Redis
from redis.exceptions import RedisError

from service_guard import rate_limit

REFRESH_SECONDS = 0.5
SNAPSHOT_MAX_AGE = 2.0
CONTROLS_PATH = "internal/service-controls"


def log(event: str, **fields) -> None:
    print(json.dumps({"event": event, **fields}, default=str), flush=True)


@dataclass(frozen=True)
class Control:
    id: UUID
    session_id: UUID
    expires_at: datetime


class ServiceGuard:
    def __init__(self, service_id: str, api: httpx.AsyncClient, redis: Redis) -> None:
        self.service_id = service_id
        self.api = api
        self.redis = redis
        self.controls: dict[UUID, Control] = {}
        self.ended: dict[UUID, tuple[Control, float, datetime]] = {}
        self.received_at = float("-inf")

    async def refresh(self) -> None:
        received_at = time.monotonic()
        response = await self.api.get(CONTROLS_PATH)
        response.raise_for_status()
        entries = response.json()
        controls = {}
        to_ack = []
        for entry in entries:
            if entry["service_id"] != self.service_id or entry["state"] not in ("approved", "active"):
                raise ValueError("Control snapshot contains an invalid service or state")
            control = Control(
                UUID(entry["control_id"]), UUID(entry["session_id"]),
                datetime.fromisoformat(entry["expires_at"].replace("Z", "+00:00")),
            )
            controls[control.session_id] = control
            if entry["state"] == "approved":
                to_ack.append(control)

        previous = self.controls
        self.controls = controls
        self.received_at = received_at
        for session_id, control in previous.items():
            if controls.get(session_id) != control:
                log("control_removed", control_id=control.id, session_id=session_id)
                self.ended[session_id] = (control, received_at, datetime.now(timezone.utc))
        self.ended = {
            session_id: entry for session_id, entry in self.ended.items()
            if session_id not in controls and received_at - entry[1] <= 600
        }
        for control in controls.values():
            if previous.get(control.session_id) != control:
                log(
                    "control_loaded", control_id=control.id, session_id=control.session_id,
                    expires_at=control.expires_at,
                )
        for control in to_ack:
            ack = await self.api.post(f"{CONTROLS_PATH}/{control.id}/loaded")
            ack.raise_for_status()

    async def refresh_loop(self) -> None:
        while True:
            try:
                await self.refresh()
            except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
                log("guard_degraded", reason="snapshot_refresh_failed", error=type(exc).__name__)
            await asyncio.sleep(REFRESH_SECONDS)

    async def limit(self, session_id: UUID, request_id: str | None) -> tuple[int, UUID] | None:
        if time.monotonic() - self.received_at > SNAPSHOT_MAX_AGE:
            log("guard_degraded", reason="snapshot_stale", request_id=request_id)
            return None
        control = self.controls.get(session_id)
        if control is None or control.expires_at <= datetime.now(timezone.utc):
            return None
        try:
            delay = await rate_limit.check(
                self.redis, self.service_id, control.id, session_id, control.expires_at
            )
        except RedisError as exc:
            log("guard_degraded", reason="counter_unavailable", request_id=request_id,
                control_id=control.id, error=type(exc).__name__)
            return None
        if delay:
            log(
                "rate_limited", request_id=request_id, session_id=session_id,
                control_id=control.id, retry_after=delay,
            )
            return delay, control.id
        return None

    async def report_hit(
        self, control_id: UUID, session_id: UUID, request_id: UUID, enforced_at: datetime,
    ) -> None:
        await self.submit(f"{CONTROLS_PATH}/{control_id}/hit", {
            "request_id": str(request_id), "session_id": str(session_id),
            "enforced_at": enforced_at.isoformat(),
        })

    async def observe(
        self, session_id: UUID | None, request_id: UUID, handled_at: datetime,
        status_code: int = 200, path_key: str | None = None, permission_decision: str | None = None,
        *, route_group: str | None = None, profile_only: bool = False, missing_resource_state: str | None = None,
        automation_kind: str | None = None, referrer_kind: str | None = None, resource_units: int | None = None,
    ) -> None:
        payload = {
            "observation_id": str(uuid4()),
            "request_id": str(request_id),
            "session_id": str(session_id) if session_id is not None else None,
            "handled_at": handled_at.isoformat(),
            "status_code": status_code,
            "path_key": path_key,
        }
        if permission_decision is not None:
            payload["permission_decision"] = permission_decision
        if route_group is not None:
            payload.update(route_group=route_group, profile_only=profile_only)
        if missing_resource_state is not None:
            payload["missing_resource_state"] = missing_resource_state
        if automation_kind is not None:
            payload["automation_kind"] = automation_kind
        if referrer_kind is not None:
            payload["referrer_kind"] = referrer_kind
        if resource_units is not None:
            payload["resource_units"] = resource_units
        await self.submit(f"{CONTROLS_PATH}/observations", payload)
        if not profile_only and permission_decision is None and 200 <= status_code <= 299 and session_id is not None:
            await self.report_recovery(session_id, request_id, handled_at)

    async def publish_directory(
        self, session_id: UUID, request_id: UUID, served_at: datetime, version: str, path_keys: list[str],
    ) -> None:
        await self.submit(f"{CONTROLS_PATH}/directory-publications", {
            "session_id": str(session_id),
            "request_id": str(request_id),
            "served_at": served_at.isoformat(),
            "directory_version": version,
            "path_keys": path_keys,
        })

    async def report_recovery(self, session_id: UUID, request_id: UUID, handled_at: datetime) -> None:
        ended = self.ended.get(session_id)
        if ended is None or handled_at < ended[2] or time.monotonic() - self.received_at > SNAPSHOT_MAX_AGE:
            return
        control, _, _ = ended
        if await self.submit(f"{CONTROLS_PATH}/{control.id}/restored", {
            "request_id": str(request_id), "session_id": str(session_id),
            "handled_at": handled_at.isoformat(),
        }) and self.ended.get(session_id) == ended:
            self.ended.pop(session_id, None)

    async def submit(self, path: str, payload: dict) -> bool:
        try:
            response = await self.api.post(path, json=payload)
            response.raise_for_status()
        except httpx.HTTPError as exc:
            log("observation_failed", request_id=payload["request_id"], error=type(exc).__name__)
            return False
        return True
