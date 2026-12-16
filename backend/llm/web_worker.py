"""Process typed Web review jobs outside the HTTP request path."""

import argparse
import asyncio
import logging
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

import httpx
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

from backend.core.config import Settings, get_settings
from backend.db.session import SessionLocal
from backend.llm.client import PROVIDER_DEFAULTS, _endpoint
from backend.llm.prompts import load_prompt
from backend.policy.protected_services import scan_protected_routes
from backend.policy.web_review import claim_one, finish, prepare
from backend.schemas.web_review import (
    PROMPT_VERSIONS, InferenceRead, PermissionFinding, PermissionSummary, RouteDeviationSummary,
    RouteRecommendation, StoredWebSummary,
    TokenUsage, WebBehaviorFinding, WebBehaviorSummary, WebRecommendation, WebSummary, prompt_version,
)

LOGGER = logging.getLogger(__name__)
AUDIT_GRACE = timedelta(milliseconds=750)
ROUTE_SCAN_SECONDS = 5


@dataclass(frozen=True)
class Result:
    recommendation: WebRecommendation | None
    model: str
    usage: TokenUsage | None = None


class Model(Protocol):
    async def analyze(self, summary: StoredWebSummary) -> Result: ...


def assess_permission_threshold(summary: PermissionSummary) -> PermissionFinding:
    if summary.distinct_unexplained_resources >= 3:
        assessment, reason, refs = (
            "suspicious", "至少三个不同资源的权限拒绝没有过期或撤销说明。",
            ["distinct_unexplained_resources"],
        )
    elif summary.expired_share_denial_count + summary.revoked_grant_denial_count == summary.permission_denial_count:
        assessment, reason, refs = (
            "explained", "拒绝均由应用确认的分享过期或授权撤销解释。",
            ["expired_share_denial_count", "revoked_grant_denial_count"],
        )
    else:
        assessment, reason, refs = (
            "inconclusive", "独立的无解释资源拒绝不足三个。", ["distinct_unexplained_resources"],
        )
    return PermissionFinding(
        action="monitor", assessment=assessment, reason=reason, feature_refs=refs,
    )


class FixedThreshold:
    async def analyze(self, summary: StoredWebSummary) -> Result:
        if isinstance(summary, RouteDeviationSummary):
            return Result(RouteRecommendation(
                action="rate_limit" if summary.eligible() else "monitor",
                reason="会话在两个半窗口持续超过路由访问基线。",
                feature_refs=["first_half_requests", "second_half_requests", "baseline_p95_per_half"],
            ), "fixed-route-v1")
        if isinstance(summary, PermissionSummary):
            return Result(assess_permission_threshold(summary), "fixed-permission-v1")
        if isinstance(summary, WebBehaviorSummary):
            burst = summary.retired_burst()
            confirmed = summary.rapid_unlisted() or summary.persistent_target()
            retired = summary.retired_404_count == summary.not_found_count
            assessment = "suspicious" if burst or confirmed else "explained" if retired else "inconclusive"
            reason = (
                "退役资源在短时内被批量枚举。" if burst
                else "应用未登记的资源访问呈短时广度或跨时重复。" if confirmed
                else "应用记录为退役资源。" if retired
                else "未找到足够的资源访问行为信号。"
            )
            refs = (
                ["distinct_retired_paths", "retired_span_ms"] if burst
                else ["retired_404_count"] if retired
                else ["distinct_unlisted_paths", "unlisted_span_ms"]
            )
            return Result(WebBehaviorFinding(
                action="monitor", assessment=assessment, reason=reason, feature_refs=refs,
            ), "fixed-web-behavior-v1")
        if isinstance(summary, WebSummary):
            return Result(WebRecommendation(
                action="monitor", reason="缺失路径不足以单独授权会话限速，保留观察。",
                feature_refs=["not_found_count", "unknown_link_404_count"],
            ), "fixed-threshold-v2")
        eligible = summary.distinct_not_found_paths >= 4 and summary.success_count <= 1
        return Result(WebRecommendation(
            action="rate_limit" if eligible else "monitor",
            reason="固定阈值要求首次观察窗口包含至少四个缺失路径，且成功请求至多一次。",
            feature_refs=["not_found_count", "distinct_not_found_paths", "success_count"],
        ), "fixed-threshold-v1")


class ReviewStub:
    def __init__(self, delay: float) -> None:
        self.delay = delay

    async def analyze(self, summary: StoredWebSummary) -> Result:
        await asyncio.sleep(self.delay)
        if isinstance(summary, PermissionSummary):
            return Result(PermissionFinding(
                action="monitor", assessment="inconclusive", reason="Test double.",
                feature_refs=["permission_denial_count"],
            ), "web-review-stub")
        if isinstance(summary, WebBehaviorSummary):
            return Result(WebBehaviorFinding(action="monitor", assessment="inconclusive", reason="Test double.",
                                              feature_refs=["unlisted_404_count"]), "web-review-stub")
        if isinstance(summary, RouteDeviationSummary):
            return Result(RouteRecommendation(
                action="monitor", reason="Test double for route deviation.",
                feature_refs=["second_half_requests"],
            ), "web-review-stub")
        return Result(WebRecommendation(
            action="rate_limit", reason="Test double for the repeated 404 signal.",
            feature_refs=["not_found_count", "distinct_not_found_paths"],
        ), "web-review-stub")


def read_usage(data: dict) -> TokenUsage | None:
    usage = data.get("usage")
    if not isinstance(usage, dict):
        return None
    details = usage.get("prompt_tokens_details")
    cached = usage.get("prompt_cache_hit_tokens")
    if cached is None and isinstance(details, dict):
        cached = details.get("cached_tokens")
    try:
        tokens = TokenUsage(
            input_tokens=usage.get("prompt_tokens"), output_tokens=usage.get("completion_tokens"),
            cached_input_tokens=cached,
        )
    except ValidationError:
        return None
    if cached is not None and cached > tokens.input_tokens:
        return None
    return tokens


class SummaryModel:
    def __init__(self, settings: Settings, api_key: str = "") -> None:
        self.provider = settings.web_review_provider
        defaults = PROVIDER_DEFAULTS[self.provider]
        self.url = _endpoint(settings.web_review_base_url or defaults["base_url"])
        self.model = settings.web_review_model or defaults["model"]
        self.api_key = (api_key or settings.web_review_api_key.get_secret_value()).lstrip("\ufeff").strip()
        self.openai_reasoning_effort = settings.web_review_openai_reasoning_effort
        self.warmup_enabled = settings.web_review_warmup_enabled
        self.warmup_timeout = settings.web_review_warmup_timeout_seconds
        self.warmup_interval = settings.web_review_warmup_interval_seconds
        self.warmup_keep_alive = settings.web_review_warmup_keep_alive.strip()
        self._warm_until = 0.0
        self._ready = False
        if not self.api_key or not self.model:
            raise ValueError("Configure the Web review provider credentials and model")
        self.prompts = {version: load_prompt(version) for version in PROMPT_VERSIONS.values()}

    async def warmup(self) -> bool:
        """Load the provider model before a review job needs it.

        The request is intentionally tiny. Its longer timeout and retry
        backoff are separate from the four-second review deadline, so a cold
        local model is loaded once instead of failing every queued job.
        """
        if not self.warmup_enabled:
            return True
        if time.monotonic() < self._warm_until:
            return self._ready
        body = {
            "model": self.model,
            "temperature": 0,
            "max_tokens": 1,
            "messages": [{"role": "user", "content": "Reply with OK."}],
        }
        if self.warmup_keep_alive:
            body["keep_alive"] = self.warmup_keep_alive
        if self.provider == "deepseek":
            body["thinking"] = {"type": "disabled"}
        elif self.openai_reasoning_effort:
            body["reasoning_effort"] = self.openai_reasoning_effort
        try:
            async with httpx.AsyncClient(
                timeout=self.warmup_timeout, trust_env=False, follow_redirects=False,
            ) as client:
                response = await client.post(
                    self.url,
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    json=body,
                )
            response.raise_for_status()
        except (httpx.HTTPError, asyncio.TimeoutError):
            self._warm_until = time.monotonic() + min(5, self.warmup_interval)
            self._ready = False
            raise
        self._warm_until = time.monotonic() + self.warmup_interval
        self._ready = True
        LOGGER.info("Web review model warm-up complete")
        return True

    async def analyze(self, summary: StoredWebSummary) -> Result:
        body = {
            "model": self.model,
            "temperature": 0,
            "max_tokens": 96 if isinstance(summary, PermissionSummary) else 384,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": self.prompts[prompt_version(summary)]},
                {"role": "user", "content": summary.model_dump_json()},
            ],
        }
        if self.provider == "deepseek":
            body["thinking"] = {"type": "disabled"}
        elif self.openai_reasoning_effort:
            body["reasoning_effort"] = self.openai_reasoning_effort
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False) as client:
            response = await client.post(
                self.url,
                headers={"Authorization": f"Bearer {self.api_key}"},
                json=body,
            )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError("Invalid provider envelope")
        served_model = str(data.get("model") or self.model)[:64]
        usage = read_usage(data)
        try:
            choice = data["choices"][0]
            content = choice["message"]["content"]
            if isinstance(summary, PermissionSummary):
                schema = PermissionFinding
            elif isinstance(summary, WebBehaviorSummary):
                schema = WebBehaviorFinding
            elif isinstance(summary, RouteDeviationSummary):
                schema = RouteRecommendation
            else:
                schema = WebRecommendation
            result = schema.model_validate_json(content)
        except (ValueError, KeyError, IndexError, TypeError):
            LOGGER.warning("Provider returned an invalid Web recommendation")
            result = None
        self._warm_until = time.monotonic() + self.warmup_interval
        self._ready = True
        return Result(result, served_model, usage)


async def run_once(settings: Settings, model: Model) -> bool:
    service_id = settings.service_control_service_id
    with SessionLocal() as db:
        claim = claim_one(db, service_id, audit_grace=AUDIT_GRACE)
    if claim is None:
        return False

    recommendation, served_model, failure, inference = None, None, None, None
    try:
        with SessionLocal() as db:
            summary = prepare(db, claim, service_id, settings.web_review_min_risk)
            review_now = db.scalar(select(func.clock_timestamp())) if summary is not None else None
    except (SQLAlchemyError, ValidationError):
        failure = "context_unavailable"
    else:
        if summary is None:
            return True
        remaining = (claim.expires_at - review_now).total_seconds()
        # Keep time for fenced writeback inside the same lease.
        budget = min(settings.web_review_model_timeout, remaining - 0.2)
        if budget <= 0:
            failure = "model_timeout"
        else:
            started_at, monotonic = datetime.now(timezone.utc), time.monotonic()
            provider = settings.web_review_provider
            usage = None
            try:
                fixed = None
                if provider in ("deepseek", "openai"):
                    if isinstance(summary, PermissionSummary):
                        finding = assess_permission_threshold(summary)
                        if finding.assessment != "inconclusive" or summary.distinct_unexplained_resources < 2:
                            fixed = Result(finding, "fixed-permission-v1")
                    elif isinstance(summary, WebBehaviorSummary):
                        # This signal's deterministic evidence gate settles all three shadow assessments.
                        fixed = await FixedThreshold().analyze(summary)
                if fixed is not None:
                    result, provider = fixed, "threshold"
                else:
                    result = await asyncio.wait_for(model.analyze(summary), budget)
                recommendation, served_model, usage = result.recommendation, result.model, result.usage
                if recommendation is None:
                    failure = "invalid_model_output"
            except (asyncio.TimeoutError, httpx.TimeoutException):
                failure = "model_timeout"
            except httpx.HTTPError:
                failure = "model_unavailable"
            except (ValueError, KeyError, IndexError, TypeError):
                failure = "invalid_model_output"
            inference = InferenceRead(
                provider=provider, started_at=started_at, usage=usage,
                duration_ms=round((time.monotonic() - monotonic) * 1000),
            )

    with SessionLocal() as db:
        finish(
            db, claim, service_id, settings.web_review_mode, settings.service_control_ttl_seconds,
            recommendation=recommendation, model=served_model, failure=failure, inference=inference,
        )
    return True


async def run(settings: Settings, model: Model, once: bool = False) -> None:
    next_route_scan = 0.0
    ready_path = Path(settings.web_review_ready_file) if settings.web_review_ready_file else None
    ready_written = False
    if ready_path is not None:
        try:
            ready_path.unlink(missing_ok=True)
        except OSError as exc:
            LOGGER.warning("Could not remove Web review readiness marker (%s)", type(exc).__name__)
    while True:
        if time.monotonic() >= next_route_scan:
            next_route_scan = time.monotonic() + ROUTE_SCAN_SECONDS
            try:
                with SessionLocal() as db:
                    scan_protected_routes(db, settings.service_control_service_id)
            except SQLAlchemyError as exc:
                LOGGER.warning("Protected service scan failed (%s)", type(exc).__name__)
        model_ready = True
        warmup = getattr(model, "warmup", None)
        if callable(warmup):
            try:
                model_ready = bool(await warmup())
            except (httpx.HTTPError, asyncio.TimeoutError, ValueError) as exc:
                model_ready = False
                LOGGER.warning("Web review model warm-up failed (%s)", type(exc).__name__)
        if ready_path is not None:
            try:
                if model_ready and not ready_written:
                    ready_path.write_text("ready\n", encoding="utf-8")
                    ready_written = True
                elif not model_ready and ready_written:
                    ready_path.unlink(missing_ok=True)
                    ready_written = False
            except OSError as exc:
                LOGGER.warning("Could not update Web review readiness marker (%s)", type(exc).__name__)
        try:
            processed = await run_once(settings, model) if model_ready else False
        except SQLAlchemyError as exc:
            LOGGER.warning("Web review database operation failed (%s)", type(exc).__name__)
            processed = False
        if once:
            return
        if not processed:
            await asyncio.sleep(0.2)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--key-stdin", action="store_true")
    args = parser.parse_args()
    settings = get_settings()
    if settings.web_review_mode == "off":
        parser.exit(0, "Web review is off\n")
    key = sys.stdin.read(4096) if args.key_stdin else ""
    model: Model
    if settings.web_review_provider == "stub":
        model = ReviewStub(settings.web_review_stub_delay)
    elif settings.web_review_provider == "threshold":
        model = FixedThreshold()
    else:
        model = SummaryModel(settings, key)
    asyncio.run(run(settings, model, args.once))


if __name__ == "__main__":
    main()
