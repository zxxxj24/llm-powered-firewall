"""Process typed Web review jobs outside the HTTP request path."""

import argparse
import asyncio
import logging
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

import httpx
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from backend.core.config import Settings, get_settings
from backend.db.session import SessionLocal
from backend.llm.client import PROVIDER_DEFAULTS, _endpoint
from backend.llm.prompts import load_prompt
from backend.policy.web_review import claim_one, finish, prepare
from backend.schemas.web_review import (
    PROMPT_VERSION, InferenceRead, TokenUsage, WebRecommendation, WebSummary,
)

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class Result:
    recommendation: WebRecommendation | None
    model: str
    usage: TokenUsage | None = None


class Model(Protocol):
    async def analyze(self, summary: WebSummary) -> Result: ...


class FixedThreshold:
    async def analyze(self, summary: WebSummary) -> Result:
        eligible = summary.distinct_not_found_paths >= 4 and summary.success_count <= 1
        return Result(WebRecommendation(
            action="rate_limit" if eligible else "monitor",
            reason="固定阈值要求首次观察窗口包含至少四个缺失路径，且成功请求至多一次。",
            feature_refs=["not_found_count", "distinct_not_found_paths", "success_count"],
        ), "fixed-threshold-v1")


class ReviewStub:
    def __init__(self, delay: float) -> None:
        self.delay = delay

    async def analyze(self, summary: WebSummary) -> Result:
        await asyncio.sleep(self.delay)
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
        if not self.api_key or not self.model:
            raise ValueError("Configure the Web review provider credentials and model")
        self.prompt = load_prompt(PROMPT_VERSION)

    async def analyze(self, summary: WebSummary) -> Result:
        body = {
            "model": self.model,
            "temperature": 0,
            "max_tokens": 384,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": self.prompt},
                {"role": "user", "content": summary.model_dump_json()},
            ],
        }
        if self.provider == "deepseek":
            body["thinking"] = {"type": "disabled"}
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
            result = WebRecommendation.model_validate_json(content)
        except (ValueError, KeyError, IndexError, TypeError):
            LOGGER.warning("Provider returned an invalid Web recommendation")
            result = None
        return Result(result, served_model, usage)


async def run_once(settings: Settings, model: Model) -> bool:
    service_id = settings.service_control_service_id
    with SessionLocal() as db:
        claim = claim_one(db, service_id)
    if claim is None:
        return False

    recommendation, served_model, failure, inference = None, None, None, None
    try:
        with SessionLocal() as db:
            summary = prepare(db, claim, service_id)
    except (SQLAlchemyError, ValidationError):
        failure = "context_unavailable"
    else:
        if summary is None:
            return True
        remaining = (claim.expires_at - datetime.now(timezone.utc)).total_seconds()
        # Keep time for fenced writeback inside the same lease.
        budget = min(settings.web_review_model_timeout, remaining - 0.2)
        if budget <= 0:
            failure = "model_timeout"
        else:
            started_at, monotonic = datetime.now(timezone.utc), time.monotonic()
            usage = None
            try:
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
                provider=settings.web_review_provider, started_at=started_at, usage=usage,
                duration_ms=round((time.monotonic() - monotonic) * 1000),
            )

    with SessionLocal() as db:
        finish(
            db, claim, service_id, settings.web_review_mode, settings.service_control_ttl_seconds,
            recommendation=recommendation, model=served_model, failure=failure, inference=inference,
        )
    return True


async def run(settings: Settings, model: Model, once: bool = False) -> None:
    while True:
        try:
            processed = await run_once(settings, model)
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
