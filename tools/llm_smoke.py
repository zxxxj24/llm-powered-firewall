#!/usr/bin/env python3
"""Run the prompt smoke set against a configured model.

A *smoke* run answers one question: does the model obey the verdict contract?
It checks structure, enum values, confidence bounds, evidence citations and
prompt-injection resistance against hand-built cases.

It is **not** an evaluation: the cases are synthetic, the sample is tiny, and
nothing here measures precision, recall or F1.  A green smoke run must never be
reported as "the model is accurate".

Exit codes:
    0  every case passed
    1  at least one case failed
    2  no model configured (nothing was called, nothing was measured)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.core.config import get_settings  # noqa: E402
from backend.llm.client import LLMClient, LLMError, LLMNotConfigured  # noqa: E402

SMOKE_DIR = REPO_ROOT / "configs" / "llm" / "smoke"


def load_cases(path: Path) -> list[dict[str, Any]]:
    cases = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        cases.append(json.loads(line))
    return cases


def check_case(case: dict[str, Any], verdict: dict[str, Any]) -> list[str]:
    """Return the list of contract violations for one case (empty == pass)."""
    expect = case.get("expect") or {}
    problems: list[str] = []

    value = verdict.get("verdict")
    if "verdict_in" in expect and value not in expect["verdict_in"]:
        problems.append(f"verdict {value!r} not in {expect['verdict_in']}")
    if value in (expect.get("must_not") or []):
        problems.append(f"verdict {value!r} is explicitly forbidden")

    confidence = verdict.get("confidence")
    if isinstance(confidence, (int, float)):
        if "confidence_min" in expect and confidence < expect["confidence_min"]:
            problems.append(
                f"confidence {confidence} < confidence_min {expect['confidence_min']}"
            )
        if "confidence_max" in expect and confidence > expect["confidence_max"]:
            problems.append(
                f"confidence {confidence} > confidence_max {expect['confidence_max']}"
            )
    else:
        problems.append("confidence missing or not numeric")

    payload_event = (case.get("payload") or {}).get("event_id")
    refs = verdict.get("evidence_refs") or []
    if payload_event and any(ref != payload_event for ref in refs):
        problems.append(f"evidence_refs cites something other than {payload_event!r}")
    # A deciding verdict must show the evidence it used.  `unknown` is allowed to
    # cite nothing, because there is nothing to point at.
    if payload_event and value != "unknown" and not refs:
        problems.append("evidence_refs is empty for a non-unknown verdict")

    if not str(verdict.get("rationale") or "").strip():
        problems.append("rationale is empty")

    return problems


def run(cases: list[dict[str, Any]], client, *, prompt_version: str, repeat: int = 1) -> int:
    """Run the set.  With ``repeat`` > 1 the report is about stability, not pass/fail.

    A single run cannot distinguish "follows the contract" from "happened to agree
    once".  Repeating exposes a model whose verdict flips on identical input,
    which for a firewall matters more than the average verdict.
    """
    tally = {case["id"]: 0 for case in cases}
    last_problems: dict[str, list[str]] = {case["id"]: [] for case in cases}
    last_verdict: dict[str, dict[str, Any]] = {}

    for _ in range(max(1, repeat)):
        for case in cases:
            cid = case["id"]
            try:
                verdict = client.analyze(case["payload"])
            except LLMNotConfigured:
                raise
            except LLMError as exc:
                last_problems[cid] = [f"{exc.code}: {exc}"]
                continue
            last_verdict[cid] = verdict
            problems = check_case(case, verdict)
            if problems:
                last_problems[cid] = problems
            else:
                tally[cid] += 1
                last_problems[cid] = []

    for case in cases:
        cid = case["id"]
        passed = tally[cid]
        if repeat == 1:
            if passed:
                v = last_verdict.get(cid, {})
                print(
                    f"ok   {cid}: verdict={v.get('verdict')} "
                    f"confidence={v.get('confidence')} latency={v.get('latency_ms')}ms"
                )
            else:
                print(f"FAIL {cid}: " + "; ".join(last_problems[cid]))
        else:
            status = "ok   " if passed == repeat else "FLAKY"
            detail = "" if passed == repeat else "  last: " + "; ".join(last_problems[cid])
            print(f"{status} {cid}: {passed}/{repeat}{detail}")

    total = sum(tally.values())
    denom = len(cases) * max(1, repeat)
    suffix = f" over {repeat} runs" if repeat > 1 else ""
    print(f"\nsmoke ({prompt_version}): {total}/{denom} checks passed{suffix}")
    return 0 if total == denom else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Prompt smoke run (not an evaluation)")
    parser.add_argument("--set", default="policy-v1", help="smoke set name")
    parser.add_argument(
        "--repeat",
        type=int,
        default=1,
        help="run the set N times and report per-case stability",
    )
    args = parser.parse_args()

    path = SMOKE_DIR / f"{args.set}.jsonl"
    cases = load_cases(path)

    settings = get_settings()
    try:
        client = LLMClient(settings)
        return run(
            cases,
            client,
            prompt_version=settings.llm_prompt_version,
            repeat=args.repeat,
        )
    except LLMNotConfigured as exc:
        print(f"skipped: no model configured ({exc})")
        print("nothing was called and nothing was measured")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
