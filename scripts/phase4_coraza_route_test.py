#!/usr/bin/env python3
"""Verify Coraza native block + platform confidence routing on real requests.

Uses the existing Compose Coraza service through the existing backend task API.
The backend container is the phase-2 image, so routing is computed by the current
repository adapter from the real audit record, not by the old container.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

from backend.detection.adapters import parse_coraza

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence" / "phase4"
API = "http://127.0.0.1:8000/api/v1"
CASES = [
    {"id": "normal", "method": "GET", "path": "/", "query": {"phase4": "normal"}},
    {
        "id": "sqli",
        "method": "GET",
        "path": "/",
        "query": {"id": "1 UNION SELECT username,password FROM users", "phase4": "sqli"},
    },
    {
        "id": "xss",
        "method": "GET",
        "path": "/",
        "query": {"q": "<script>alert(1)</script>", "phase4": "xss"},
    },
]


def wait(client: httpx.Client, task_id: str) -> dict:
    deadline = time.time() + 30
    last = {}
    while time.time() < deadline:
        last = client.get(f"{API}/detection/tasks/{task_id}").json()
        if last.get("status") in {"succeeded", "failed"}:
            return last
        time.sleep(0.4)
    return last


def main() -> int:
    EVID.mkdir(parents=True, exist_ok=True)
    results = []
    with httpx.Client(timeout=20, trust_env=False) as client:
        for case in CASES:
            payload = {
                "engine": "coraza",
                "input_type": "http",
                "http": {"method": case["method"], "path": case["path"], "query": case["query"]},
            }
            created = client.post(f"{API}/detection/tasks", json=payload)
            created.raise_for_status()
            task = created.json()
            final = wait(client, task["task_id"])
            status = (final.get("run_metadata") or {}).get("http_status")
            raw_dir = ROOT / "data" / "raw" / "coraza" / task["task_id"]
            for _ in range(20):
                if (raw_dir / "audit.log").is_file():
                    break
                time.sleep(0.2)
            parsed = parse_coraza(raw_dir, task["task_id"], int(status or 0), case["method"], case["path"])
            event = parsed.events[0] if parsed.events else None
            normalized = (event.normalized_data if event else {}) or {}
            results.append(
                {
                    "case": case["id"],
                    "task_id": task["task_id"],
                    "http_status": status,
                    "event_action": event.action if event else None,
                    "event_verdict": event.verdict if event else None,
                    "confidence": event.confidence if event else None,
                    "decision_route": event.decision_route if event else None,
                    "analysis_status": event.analysis_status if event else None,
                    "rule_ids": normalized.get("rule_ids"),
                    "blocked": normalized.get("blocked"),
                    "outcome": normalized.get("outcome"),
                    "error": final.get("error_message"),
                }
            )
    payload = {"results": results, "all_expected": all(
        (item["case"] == "normal" and item["http_status"] == 200 and item["decision_route"] == "record")
        or (item["case"] != "normal" and item["http_status"] == 403 and item["decision_route"] == "auto_block")
        for item in results
    )}
    (EVID / "coraza-routing.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if payload["all_expected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
