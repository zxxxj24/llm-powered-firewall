"""Step 4: the real-model client, verified without a real key.

A network transport is injected, so every code path (prompt loading, request
shape, retry, schema validation, fabricated evidence) is exercised against
synthetic provider responses.  This proves the *plumbing*; it does NOT prove any
model's judgement quality, and no metric here may be reported as an evaluation.
"""

from __future__ import annotations

import json

import httpx
import pytest

from backend.core.config import Settings
from backend.llm.client import LLMClient, LLMError, LLMNotConfigured
from backend.llm.prompts import PromptNotFound, load_prompt

PAYLOAD = {"event_id": "evt:test:1", "label": "attack", "src_ip": "10.0.0.2"}


def _settings(**overrides) -> Settings:
    base = {
        "database_url": "postgresql+psycopg://unused/unused",
        "llm_enabled": True,
        "llm_provider": "deepseek",
        "llm_api_key": "test-key",
        "llm_model": "",
        "llm_base_url": "",
        "llm_prompt_version": "policy-v1",
    }
    base.update(overrides)
    return Settings(**base)


def _client(handler, **overrides) -> LLMClient:
    return LLMClient(
        _settings(**overrides),
        transport=httpx.MockTransport(handler),
        backoff_seconds=0.0,
    )


def _answer(**overrides) -> dict:
    value = {
        "verdict": "malicious",
        "confidence": 0.93,
        "attack_type": "sql_injection",
        "rationale": "UNION SELECT in the request path with a matching signature",
        "recommended_action": "block",
        "evidence_refs": ["evt:test:1"],
    }
    value.update(overrides)
    return value


def _ok(content: dict) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps(content)}}],
            "usage": {"prompt_tokens": 800, "completion_tokens": 60, "total_tokens": 860},
        },
    )


def test_prompt_v1_exists_and_is_loaded() -> None:
    text = load_prompt("policy-v1")
    assert "untrusted data" in text
    assert "evidence_refs" in text


def test_missing_prompt_version_is_a_hard_error() -> None:
    with pytest.raises(PromptNotFound):
        load_prompt("policy-does-not-exist")
    with pytest.raises(PromptNotFound):
        load_prompt("../secrets")


def test_deepseek_defaults_fill_base_url_and_model() -> None:
    client = _client(lambda request: _ok(_answer()))
    assert client.base_url == "https://api.deepseek.com"
    assert client.model == "deepseek-flash"
    assert client.name == "deepseek"


def test_served_model_is_recorded_not_just_the_requested_one() -> None:
    """An alias may be served by a different build; evidence must show the real one."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "deepseek-flash-1017",
                "choices": [{"message": {"content": json.dumps(_answer())}}],
            },
        )

    result = _client(handler).analyze(PAYLOAD)
    assert result["model"] == "deepseek-flash-1017"
    assert result["model_requested"] == "deepseek-flash"


def test_request_uses_prompt_and_chat_endpoint() -> None:
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return _ok(_answer())

    client = _client(handler)
    result = client.analyze(PAYLOAD)

    assert seen["url"] == "https://api.deepseek.com/chat/completions"
    assert seen["auth"] == "Bearer test-key"
    assert seen["body"]["model"] == "deepseek-flash"
    assert seen["body"]["response_format"] == {"type": "json_object"}
    system = seen["body"]["messages"][0]["content"]
    assert "untrusted data" in system
    assert result["model"] == "deepseek-flash"
    assert result["prompt_version"] == "policy-v1"
    assert result["usage"]["total_tokens"] == 860
    assert isinstance(result["latency_ms"], int)


def test_verdict_values_are_returned() -> None:
    client = _client(lambda request: _ok(_answer()))
    result = client.analyze(PAYLOAD)
    assert result["verdict"] == "malicious"
    assert result["confidence"] == 0.93
    assert result["recommended_action"] == "block"
    assert result["evidence_refs"] == ["evt:test:1"]


def test_markdown_fence_is_tolerated() -> None:
    fenced = "```json\n" + json.dumps(_answer()) + "\n```"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": fenced}}]})

    assert _client(handler).analyze(PAYLOAD)["verdict"] == "malicious"


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        (_answer(verdict="probably-bad"), "llm_bad_verdict"),
        (_answer(confidence=1.5), "llm_bad_confidence"),
        (_answer(confidence="high"), "llm_bad_confidence"),
        (_answer(recommended_action="nuke"), "llm_bad_action"),
        (_answer(evidence_refs=["evt:invented"]), "llm_fabricated_evidence"),
        (_answer(rationale="  "), "llm_bad_rationale"),
    ],
)
def test_invalid_answers_are_rejected(answer, code) -> None:
    client = _client(lambda request: _ok(answer))
    with pytest.raises(LLMError) as excinfo:
        client.analyze(PAYLOAD)
    assert excinfo.value.code == code


def test_non_json_content_is_rejected() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "not json at all"}}]}
        )

    with pytest.raises(LLMError) as excinfo:
        _client(handler).analyze(PAYLOAD)
    assert excinfo.value.code == "llm_bad_json"


def test_retries_on_429_then_succeeds() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(429, json={"error": "rate limited"})
        return _ok(_answer())

    result = _client(handler).analyze(PAYLOAD)
    assert calls["n"] == 3
    assert result["verdict"] == "malicious"


def test_gives_up_after_max_attempts() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(503, json={"error": "unavailable"})

    with pytest.raises(LLMError) as excinfo:
        _client(handler).analyze(PAYLOAD)
    assert excinfo.value.code == "llm_unavailable"
    assert calls["n"] == 3


def test_timeout_is_retried_then_reported() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise httpx.ConnectTimeout("boom", request=request)

    with pytest.raises(LLMError) as excinfo:
        _client(handler).analyze(PAYLOAD)
    assert excinfo.value.code == "llm_unavailable"
    assert calls["n"] == 3


def test_missing_key_is_not_configured_not_a_crash() -> None:
    client = _client(lambda request: _ok(_answer()), llm_api_key="")
    with pytest.raises(LLMNotConfigured):
        client.analyze(PAYLOAD)


def test_api_key_bom_and_newline_are_stripped() -> None:
    """A key copied from a file often carries a BOM; headers must stay ASCII."""
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("authorization")
        return _ok(_answer())

    client = _client(handler, llm_api_key="\ufeffsk-test\r\n")
    client.analyze(PAYLOAD)
    assert seen["auth"] == "Bearer sk-test"


def test_disabled_is_not_configured() -> None:
    client = _client(lambda request: _ok(_answer()), llm_enabled=False)
    with pytest.raises(LLMNotConfigured):
        client.analyze(PAYLOAD)


def test_unknown_provider_is_rejected() -> None:
    client = _client(lambda request: _ok(_answer()), llm_provider="some-vendor")
    with pytest.raises(LLMNotConfigured):
        client.analyze(PAYLOAD)
