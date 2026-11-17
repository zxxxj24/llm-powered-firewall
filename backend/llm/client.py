"""OpenAI-compatible LLM client for low-confidence review.

DeepSeek is the default provider (``llm_provider=deepseek``): it speaks the
OpenAI chat-completions dialect, so the same client also fits vLLM, Ollama's
compat endpoint and OpenAI itself.

Design rules:

- the prompt is loaded from ``configs/llm/<version>.md``; there is no inline
  fallback, so a release can never ship an unreviewed prompt;
- the model's answer is *data*: it is parsed, enum-checked and range-checked, and
  any deviation raises :class:`LLMError` instead of being coerced;
- ``evidence_refs`` may only cite event ids that were actually in the payload;
- transient failures (429/5xx/timeout) are retried a bounded number of times;
- a failure must never block detection, so the worker turns every LLMError into
  a failed analysis row rather than an exception on the packet path.

No key is hard-coded.  When ``LLM_ENABLED`` is false or the key is missing the
client raises :class:`LLMNotConfigured` and the worker leaves the queue alone.
"""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from backend.core.config import Settings
from backend.llm.prompts import load_prompt

VALID_VERDICTS = {"benign", "suspicious", "malicious", "unknown"}
VALID_ACTIONS = {"allow", "alert", "block", "review"}

# Provider defaults: a provider name is enough, the rest is filled in.
# DeepSeek's current catalogue is `deepseek-flash` (served by
# DeepSeek-V4.1-Flash) and `deepseek-v4-pro`; `deepseek-chat` is a legacy V3-era
# alias that no longer appears in GET /models.
PROVIDER_DEFAULTS: dict[str, dict[str, str]] = {
    "deepseek": {"base_url": "https://api.deepseek.com", "model": "deepseek-flash"},
    "openai": {"base_url": "https://api.openai.com/v1", "model": ""},
}

RETRY_STATUS = {408, 409, 425, 429, 500, 502, 503, 504}
MAX_ATTEMPTS = 3


class LLMNotConfigured(RuntimeError):
    pass


class LLMError(RuntimeError):
    def __init__(self, message: str, *, code: str = "llm_error") -> None:
        super().__init__(message)
        self.code = code


def _endpoint(base_url: str) -> str:
    base = base_url.rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return f"{base}/chat/completions"


def _strip_code_fence(text: str) -> str:
    """Tolerate a model that wraps JSON in a markdown fence."""
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if len(lines) >= 3 and lines[-1].strip().startswith("```"):
            return "\n".join(lines[1:-1]).strip()
    return stripped


def parse_verdict(
    raw: Any,
    *,
    allowed_event_ids: set[str],
    model: str,
    prompt_version: str,
) -> dict[str, Any]:
    """Validate a model answer against the verdict contract."""
    if not isinstance(raw, dict):
        raise LLMError("model content is not a JSON object", code="llm_bad_shape")

    verdict = raw.get("verdict")
    if verdict not in VALID_VERDICTS:
        raise LLMError(f"unsupported verdict {verdict!r}", code="llm_bad_verdict")

    confidence = raw.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise LLMError("confidence must be a number", code="llm_bad_confidence")
    confidence = float(confidence)
    if not 0.0 <= confidence <= 1.0:
        raise LLMError("confidence must be within 0..1", code="llm_bad_confidence")

    action = raw.get("recommended_action", "review")
    if action not in VALID_ACTIONS:
        raise LLMError(f"unsupported recommended_action {action!r}", code="llm_bad_action")

    refs = raw.get("evidence_refs") or []
    if not isinstance(refs, list) or any(not isinstance(ref, str) for ref in refs):
        raise LLMError("evidence_refs must be a list of strings", code="llm_bad_refs")
    unknown = [ref for ref in refs if ref not in allowed_event_ids]
    if unknown:
        # A citation that does not exist is fabricated evidence.
        raise LLMError(
            f"evidence_refs cites unknown event ids: {unknown[:3]}",
            code="llm_fabricated_evidence",
        )

    rationale = raw.get("rationale")
    if not isinstance(rationale, str) or not rationale.strip():
        raise LLMError("rationale is required", code="llm_bad_rationale")

    attack_type = raw.get("attack_type")
    if attack_type is not None and not isinstance(attack_type, str):
        raise LLMError("attack_type must be a string or null", code="llm_bad_attack_type")

    return {
        "verdict": verdict,
        "confidence": confidence,
        "attack_type": attack_type,
        "rationale": rationale.strip()[:4000],
        "recommended_action": action,
        "evidence_refs": refs,
        "model": model,
        "prompt_version": prompt_version,
    }


class LLMClient:
    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.BaseTransport | None = None,
        backoff_seconds: float = 0.5,
    ) -> None:
        self.settings = settings
        self._transport = transport
        self._backoff = backoff_seconds
        self.provider = (settings.llm_provider or "").strip().lower()
        defaults = PROVIDER_DEFAULTS.get(self.provider, {})
        self.base_url = (settings.llm_base_url or defaults.get("base_url", "")).strip()
        self.model = (settings.llm_model or defaults.get("model", "")).strip()
        self.prompt_version = settings.llm_prompt_version
        # A key copied from a file often carries a UTF-8 BOM or a trailing
        # newline; both make an HTTP header unsendable, so normalise here rather
        # than failing with an opaque UnicodeEncodeError at request time.
        self.api_key = (settings.llm_api_key or "").strip().lstrip("\ufeff").strip()

    @property
    def name(self) -> str:
        """Provider name used in worker output and audit rows."""
        return self.provider or "unknown"

    def _ensure_configured(self) -> None:
        if not self.settings.llm_enabled:
            raise LLMNotConfigured("LLM_ENABLED is false")
        if self.provider not in PROVIDER_DEFAULTS:
            raise LLMNotConfigured(
                f"LLM_PROVIDER {self.provider!r} is not one of {sorted(PROVIDER_DEFAULTS)}"
            )
        if not self.api_key:
            raise LLMNotConfigured("LLM_API_KEY is empty")
        if not self.base_url:
            raise LLMNotConfigured("LLM_BASE_URL is empty and the provider has no default")
        if not self.model:
            raise LLMNotConfigured("LLM_MODEL is empty")

    def _body(self, prompt: str, payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "model": self.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": prompt},
                {
                    "role": "user",
                    "content": json.dumps(payload, ensure_ascii=False, default=str),
                },
            ],
        }

    def _post(self, body: dict[str, Any]) -> httpx.Response:
        kwargs: dict[str, Any] = {
            "timeout": self.settings.llm_timeout_seconds,
            "trust_env": False,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        with httpx.Client(**kwargs) as client:
            return client.post(
                _endpoint(self.base_url),
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                json=body,
            )

    def analyze(self, payload: dict[str, Any]) -> dict[str, Any]:
        self._ensure_configured()
        prompt = load_prompt(self.prompt_version)
        body = self._body(prompt, payload)

        started = time.monotonic()
        response: httpx.Response | None = None
        last_error: Exception | None = None
        for attempt in range(MAX_ATTEMPTS):
            try:
                response = self._post(body)
            except httpx.TimeoutException as exc:
                last_error = exc
            except httpx.TransportError as exc:
                last_error = exc
            else:
                if response.status_code not in RETRY_STATUS:
                    break
                last_error = LLMError(
                    f"provider returned HTTP {response.status_code}",
                    code="llm_http_retryable",
                )
            if attempt + 1 < MAX_ATTEMPTS:
                time.sleep(self._backoff * (2**attempt))

        if response is None or (
            response.status_code in RETRY_STATUS and last_error is not None
        ):
            raise LLMError(
                f"{type(last_error).__name__}: {last_error}", code="llm_unavailable"
            )

        latency_ms = int((time.monotonic() - started) * 1000)

        try:
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise LLMError(
                f"provider returned HTTP {exc.response.status_code}", code="llm_http_error"
            ) from exc

        try:
            data = response.json()
            content = data["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LLMError(
                f"malformed provider response: {type(exc).__name__}", code="llm_bad_response"
            ) from exc

        try:
            raw = json.loads(_strip_code_fence(content))
        except ValueError as exc:
            raise LLMError("model content is not valid JSON", code="llm_bad_json") from exc

        allowed = {str(payload.get("event_id"))} if payload.get("event_id") else set()
        # Record what the provider says actually served the request, not only the
        # name we asked for: aliases and silent upgrades make those differ, and
        # evidence must show the model that answered.
        served_model = data.get("model") or self.model
        verdict = parse_verdict(
            raw,
            allowed_event_ids=allowed,
            model=str(served_model)[:64],
            prompt_version=self.prompt_version,
        )
        verdict["model_requested"] = self.model
        usage = data.get("usage") or {}
        verdict["usage"] = {
            "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
            "total_tokens": usage.get("total_tokens"),
        }
        verdict["latency_ms"] = latency_ms
        return verdict
