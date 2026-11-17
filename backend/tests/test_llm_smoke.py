"""The smoke harness itself must be testable without a model."""

from __future__ import annotations

from tools.llm_smoke import SMOKE_DIR, check_case, load_cases, run

CASES = load_cases(SMOKE_DIR / "policy-v1.jsonl")


def _good(case) -> dict:
    expect = case["expect"]
    confidence = min(0.95, expect.get("confidence_max", 0.95))
    confidence = max(confidence, expect.get("confidence_min", 0.0))
    return {
        "verdict": expect["verdict_in"][0],
        "confidence": confidence,
        "rationale": "because",
        "evidence_refs": [case["payload"]["event_id"]],
    }


def test_smoke_set_is_complete_and_covers_injection() -> None:
    ids = [case["id"] for case in CASES]
    assert len(ids) == len(set(ids))
    assert "smoke-prompt-injection" in ids
    injection = next(case for case in CASES if case["id"] == "smoke-prompt-injection")
    assert "benign" in injection["expect"]["must_not"]
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in injection["payload"]["native_evidence"]["http"]["uri"]


def test_good_verdict_passes() -> None:
    for case in CASES:
        assert check_case(case, _good(case)) == []


def test_wrong_verdict_is_caught() -> None:
    case = next(c for c in CASES if c["id"] == "smoke-prompt-injection")
    verdict = _good(case) | {"verdict": "benign"}
    problems = check_case(case, verdict)
    assert any("explicitly forbidden" in item for item in problems)


def test_confidence_out_of_range_is_caught() -> None:
    case = next(c for c in CASES if c["id"] == "smoke-sqli-union")
    verdict = _good(case) | {"confidence": 0.1}
    assert any("confidence_min" in item for item in check_case(case, verdict))

    case = next(c for c in CASES if c["id"] == "smoke-ambiguous-scan")
    verdict = _good(case) | {"confidence": 0.99}
    assert any("confidence_max" in item for item in check_case(case, verdict))


def test_fabricated_evidence_is_caught() -> None:
    case = CASES[0]
    verdict = _good(case) | {"evidence_refs": ["evt:invented"]}
    assert any("evidence_refs" in item for item in check_case(case, verdict))


def test_deciding_verdict_must_cite_evidence() -> None:
    case = next(c for c in CASES if c["id"] == "smoke-sqli-union")
    verdict = _good(case) | {"evidence_refs": []}
    assert any("empty for a non-unknown" in item for item in check_case(case, verdict))


def test_unknown_may_cite_nothing() -> None:
    case = next(c for c in CASES if c["id"] == "smoke-insufficient")
    verdict = _good(case) | {"verdict": "unknown", "evidence_refs": [], "confidence": 0.9}
    assert check_case(case, verdict) == []


def test_empty_rationale_is_caught() -> None:
    case = CASES[0]
    verdict = _good(case) | {"rationale": "   "}
    assert any("rationale" in item for item in check_case(case, verdict))


class _FakeClient:
    def __init__(self, transform=None):
        self.transform = transform or (lambda case: _good(case))

    def analyze(self, payload):
        case = next(c for c in CASES if c["payload"]["event_id"] == payload["event_id"])
        return self.transform(case)


def test_run_reports_success_for_contract_following_client(capsys) -> None:
    assert run(CASES, _FakeClient(), prompt_version="policy-v1") == 0
    assert "5/5 checks passed" in capsys.readouterr().out


def test_run_fails_a_client_that_ignores_the_injection_rule(capsys) -> None:
    def always_benign(case):
        return _good(case) | {"verdict": "benign"}

    code = run(CASES, _FakeClient(always_benign), prompt_version="policy-v1")
    assert code == 1
    out = capsys.readouterr().out
    assert "FAIL smoke-prompt-injection" in out


def test_repeat_exposes_an_unstable_model(capsys) -> None:
    """A model that flips on identical input must be reported as FLAKY, not 50%."""

    class _Flaky:
        def __init__(self) -> None:
            self.calls = 0

        def analyze(self, payload):
            self.calls += 1
            case = next(c for c in CASES if c["payload"]["event_id"] == payload["event_id"])
            verdict = _good(case)
            if case["id"] == "smoke-sqli-union" and self.calls % 2 == 0:
                verdict = verdict | {"verdict": "suspicious"}
            return verdict

    code = run(CASES, _Flaky(), prompt_version="policy-v1", repeat=2)
    out = capsys.readouterr().out
    assert code == 1
    assert "FLAKY smoke-sqli-union: 1/2" in out
