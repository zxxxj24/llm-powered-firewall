"""A deliberately fake LLM client used to prove the closed loop.

**This is a test double, not a model.** It never performs inference and it is
never described as an LLM verdict in reports.  Its only job is to return a
deterministic, schema-shaped verdict so that the rest of the pipeline
(verdict -> policy centre -> approved policy -> executor) can be exercised
without a provider.

Selection rules, in order:

1. ``payload["stub_verdict"]`` — an explicit scripted verdict, used by tests and
   lab scenarios so the outcome is not guessed;
2. a documented heuristic over the event summary (attack label plus a native
   engine action), clearly marked in ``rationale`` as a stub decision.

Any result carries ``model="stub-llm"`` so it can never be mistaken for a real
model's output.
"""

from __future__ import annotations

from typing import Any

from backend.llm.client import LLMError

VALID_VERDICTS = {"benign", "suspicious", "malicious", "unknown"}
VALID_ACTIONS = {"allow", "alert", "block", "review"}

STUB_MODEL = "stub-llm"
STUB_PROMPT_VERSION = "stub-v1"


class StubLLMClient:
    """Deterministic stand-in for :class:`backend.llm.client.LLMClient`."""

    name = "stub"

    def analyze(self, payload: dict[str, Any]) -> dict[str, Any]:
        scripted = payload.get("stub_verdict")
        if scripted is not None:
            return self._normalise(scripted, scripted=True)
        return self._normalise(self._heuristic(payload), scripted=False)

    @staticmethod
    def _heuristic(payload: dict[str, Any]) -> dict[str, Any]:
        label = str(payload.get("label") or "").lower()
        action = str(payload.get("action") or "").lower()
        attack = payload.get("attack_type")

        if label == "normal":
            return {
                "verdict": "benign",
                "confidence": 0.90,
                "attack_type": None,
                "rationale": "stub heuristic: event is labelled normal",
                "recommended_action": "allow",
            }
        if label == "attack" and action in {"blocked", "block", "drop", "dropped"}:
            return {
                "verdict": "malicious",
                "confidence": 0.95,
                "attack_type": attack or "unknown",
                "rationale": "stub heuristic: attack label with native enforcement action",
                "recommended_action": "block",
            }
        if label == "attack":
            return {
                "verdict": "suspicious",
                "confidence": 0.70,
                "attack_type": attack or "unknown",
                "rationale": "stub heuristic: attack label without native enforcement",
                "recommended_action": "review",
            }
        return {
            "verdict": "unknown",
            "confidence": 0.50,
            "attack_type": attack,
            "rationale": "stub heuristic: no usable label",
            "recommended_action": "review",
        }

    @staticmethod
    def _normalise(raw: dict[str, Any], *, scripted: bool) -> dict[str, Any]:
        verdict = raw.get("verdict", raw.get("llm_verdict"))
        if verdict not in VALID_VERDICTS:
            raise LLMError(f"stub verdict {verdict!r} is not in the allowed enum")
        confidence = raw.get("confidence", raw.get("llm_confidence"))
        if not isinstance(confidence, (int, float)) or not 0.0 <= float(confidence) <= 1.0:
            raise LLMError("stub confidence must be a number within 0..1")
        action = raw.get("recommended_action", "review")
        if action not in VALID_ACTIONS:
            raise LLMError(f"stub recommended_action {action!r} is not allowed")
        prefix = "scripted" if scripted else "heuristic"
        return {
            "verdict": verdict,
            "confidence": float(confidence),
            "attack_type": raw.get("attack_type"),
            "rationale": f"stub ({prefix}): {raw.get('rationale', 'no rationale')}",
            "recommended_action": action,
            "model": STUB_MODEL,
            "prompt_version": STUB_PROMPT_VERSION,
        }
