#!/usr/bin/env python3
"""Process queued low-confidence events with an optional LLM.

This worker is intentionally separate from the packet path.  It only stores the
LLM verdict for the policy centre; it does not create or execute a policy.
When the LLM is not configured the queue remains untouched and the command
reports `disabled`, so the system never pretends a review happened.
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select

REPO_ROOT = Path(__file__).resolve().parents[2]
import sys

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.core.config import get_settings  # noqa: E402
from backend.db.session import SessionLocal  # noqa: E402
from backend.llm.client import LLMClient, LLMError, LLMNotConfigured  # noqa: E402
from backend.models.analysis import AnalysisRequest  # noqa: E402


def _now() -> datetime:
    return datetime.now(timezone.utc)


def run_once(limit: int = 20) -> dict:
    settings = get_settings()
    with SessionLocal() as db:
        queued = db.scalar(
            select(func.count())
            .select_from(AnalysisRequest)
            .where(AnalysisRequest.status == "queued")
        ) or 0
        if not settings.llm_enabled:
            return {"status": "disabled", "queued": int(queued), "processed": 0}
        client = LLMClient(settings)
        rows = list(
            db.scalars(
                select(AnalysisRequest)
                .where(AnalysisRequest.status == "queued")
                .order_by(AnalysisRequest.created_at.asc())
                .limit(max(1, min(limit, 100)))
            ).all()
        )
        processed = 0
        failed = 0
        for row in rows:
            row.status = "processing"
            db.commit()
            try:
                verdict = client.analyze(row.request_payload or {})
                row.status = "completed"
                row.response = verdict
                row.model = verdict.get("model")
                row.prompt_version = verdict.get("prompt_version")
                # The verdict's confidence is stored on its own column and never
                # written into event_confidence.
                row.llm_verdict = verdict.get("verdict")
                row.llm_confidence = verdict.get("confidence")
                processed += 1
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
        return {
            "status": "ok",
            "queued": int(queued),
            "processed": processed,
            "failed": failed,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Low-confidence LLM review worker")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--limit", type=int, default=20)
    args = parser.parse_args()
    result = run_once(args.limit)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
