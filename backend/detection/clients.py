"""HTTP clients for the independent engine sidecars.

No Docker socket, no shell command and no arbitrary filesystem path is sent to
an engine.  The runner accepts a task UUID and a plain sample filename only.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

import httpx

from backend.core.config import get_settings
from backend.schemas.detection import HttpRequestSpec


class EngineError(RuntimeError):
    pass


class EngineClient:
    def __init__(self, engine: str, base_url: str, timeout: float | None = None) -> None:
        self.engine = engine
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout or get_settings().engine_timeout_seconds

    def health(self) -> dict[str, Any]:
        try:
            with httpx.Client(timeout=3.0, trust_env=False) as client:
                response = client.get(f"{self.base_url}/health")
            if response.status_code != 200:
                raise EngineError(f"engine health returned HTTP {response.status_code}")
            payload = response.json()
            if not isinstance(payload, dict):
                raise EngineError("engine health returned a non-object")
            return payload
        except Exception as exc:  # noqa: BLE001
            raise EngineError(str(exc)) from exc

    def run(self, task_id: str, input_file: str) -> dict[str, Any]:
        try:
            with httpx.Client(timeout=self.timeout, trust_env=False) as client:
                response = client.post(
                    f"{self.base_url}/run",
                    json={"task_id": task_id, "input_file": input_file},
                )
            payload = response.json()
            if not isinstance(payload, dict):
                raise EngineError("engine returned a non-object")
            if response.status_code != 200 or payload.get("status") != "succeeded":
                detail = payload.get("error") or payload.get("stderr_tail") or "engine run failed"
                raise EngineError(str(detail)[:1000])
            return payload
        except EngineError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise EngineError(str(exc)) from exc


class CorazaClient:
    """Send one controlled plaintext HTTP request through Coraza + CRS."""

    def __init__(self, base_url: str, timeout: float | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout or get_settings().engine_timeout_seconds

    def send(self, spec: HttpRequestSpec) -> httpx.Response:
        url = f"{self.base_url}{spec.path}"
        if spec.query:
            separator = "&" if "?" in url else "?"
            url = f"{url}{separator}{urlencode(spec.query, doseq=True)}"

        headers = {
            key: value
            for key, value in spec.headers.items()
            if key.lower() not in {"host", "content-length"}
        }
        cookies = dict(spec.cookies)
        content: bytes | None = None
        if spec.json_body is not None:
            import json

            content = json.dumps(spec.json_body, ensure_ascii=False).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        elif spec.form_body is not None:
            content = urlencode(spec.form_body, doseq=True).encode("utf-8")
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        elif spec.body is not None:
            content = spec.body.encode("utf-8")
            headers.setdefault("Content-Type", spec.content_type or "text/plain")

        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=False, trust_env=False) as client:
                return client.request(
                    spec.method,
                    url,
                    headers=headers,
                    cookies=cookies,
                    content=content,
                )
        except Exception as exc:  # noqa: BLE001
            raise EngineError(f"Coraza request failed: {exc}") from exc
