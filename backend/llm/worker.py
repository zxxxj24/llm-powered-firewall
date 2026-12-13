#!/usr/bin/env python3
"""Process queued low-confidence events with an LLM (or the labelled stub).

This worker is intentionally separate from the packet path.  It turns a queued
event into a verdict and hands that verdict to the policy centre; it never
creates or executes a policy itself.

Providers:

``disabled``  nothing runs, the queue is left untouched (the default);
``stub``      :class:`backend.llm.stub.StubLLMClient` — an explicit test double,
              never called a real LLM;
``openai``    the real HTTP client, only when ``LLM_ENABLED`` and credentials
              are configured.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select

REPO_ROOT = Path(__file__).resolve().parents[2]
import sys

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.core.config import get_settings  # noqa: E402
from backend.core.exceptions import AppError  # noqa: E402
from backend.db.session import SessionLocal  # noqa: E402
from backend.llm.client import LLMClient, LLMError, LLMNotConfigured  # noqa: E402
from backend.llm.stub import StubLLMClient  # noqa: E402
from backend.models.analysis import AnalysisRequest  # noqa: E402
from backend.policy.llm_intake import submit_llm_verdict  # noqa: E402
from backend.schemas.llm import LLMVerdictCreate  # noqa: E402


def _now() -> datetime:
    return datetime.now(timezone.utc)


def build_client(settings):
    """Pick the provider.  Returns ``None`` when review is disabled."""
    provider = (settings.llm_provider or "disabled").strip().lower()
    if provider == "stub":
        return StubLLMClient()
    if provider in ("deepseek", "openai") and settings.llm_enabled:
        return LLMClient(settings)
    return None


def _verdict_payload(row: AnalysisRequest, verdict: dict) -> LLMVerdictCreate:
    return LLMVerdictCreate(
        analysis_id=row.analysis_id,
        event_id=row.event_id,
        llm_verdict=verdict["verdict"],
        llm_confidence=float(verdict["confidence"]),
        attack_type=verdict.get("attack_type"),
        rationale=str(verdict.get("rationale") or "verdict without rationale")[:4000],
        evidence_refs=list(verdict.get("evidence_refs") or [row.event_id]),
        recommended_action=verdict.get("recommended_action") or "review",
        model=str(verdict.get("model") or "unknown")[:64],
        prompt_version=str(verdict.get("prompt_version") or "unknown")[:32],
    )


def run_once(limit: int = 20, *, client=None, event_id: str | None = None) -> dict:
    settings = get_settings()
    if settings.firewall_mode != "legacy":
        return {"status": "disabled", "processed": 0}
    with SessionLocal() as db:
        queued = (
            db.scalar(
                select(func.count())
                .select_from(AnalysisRequest)
                .where(AnalysisRequest.status == "queued")
            )
            or 0
        )

        active_client = client or build_client(settings)
        if active_client is None:
            return {"status": "disabled", "queued": int(queued), "processed": 0}

        statement = select(AnalysisRequest).where(AnalysisRequest.status == "queued")
        if event_id is not None:
            # Targeted reprocessing: used by the lab closure so it does not
            # consume unrelated queue rows.
            statement = statement.where(AnalysisRequest.event_id == event_id)
        rows = list(
            db.scalars(
                statement.order_by(AnalysisRequest.created_at.asc())
                .limit(max(1, min(limit, 100)))
            ).all()
        )

        processed = 0
        failed = 0
        approved = 0
        rejected = 0
        for row in rows:
            row.status = "processing"
            db.commit()
            try:
                verdict = active_client.analyze(row.request_payload or {})
            except LLMNotConfigured as exc:
                row.status = "queued"
                db.commit()
                return {
                    "status": "disabled",
                    "queued": int(queued),
                    "processed": processed,
                    "detail": str(exc),
                }
            except LLMError as exc:
                row.status = "failed"
                row.response = {"error": str(exc)[:1000]}
                failed += 1
                row.updated_at = _now()
                db.commit()
                continue

            try:
                # The verdict goes to the policy centre; this worker never
                # writes a policy state or touches the data plane itself.
                result = submit_llm_verdict(db, _verdict_payload(row, verdict))
            except AppError as exc:
                # e.g. a whitelisted address: the verdict is recorded, the
                # policy centre refuses the block.  That is a correct outcome,
                # not a worker failure.
                rejected += 1
                row.status = "completed"
                row.response = {**(row.response or {}), "policy_rejected": exc.code}
                row.updated_at = _now()
                db.commit()
                continue

            if result.policy_state == "approved":
                approved += 1
            processed += 1
            # Token/latency telemetry is evidence for Step 4 cost accounting; it
            # is never used to drive routing.
            if verdict.get("usage") or verdict.get("latency_ms") is not None:
                row.response = {
                    **(row.response or {}),
                    "usage": verdict.get("usage"),
                    "latency_ms": verdict.get("latency_ms"),
                }
            row.updated_at = _now()
            db.commit()

        return {
            "status": "ok",
            "provider": getattr(active_client, "name", "unknown"),
            "model": getattr(active_client, "model", None),
            "queued": int(queued),
            "processed": processed,
            "approved": approved,
            "rejected": rejected,
            "failed": failed,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Low-confidence LLM review worker")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument(
        "--event-id",
        default=None,
        help="process only this queued event (targeted reprocessing)",
    )
    args = parser.parse_args()
    result = run_once(args.limit, event_id=args.event_id)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
