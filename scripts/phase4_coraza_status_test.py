#!/usr/bin/env python3
"""Small live Coraza status check (block 403) after the routing changes."""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence" / "phase4"
API = "http://127.0.0.1:8000/api/v1"
CASES = [
    ("normal", "GET", "/", {"phase4": "normal"}),
    ("sqli", "GET", "/", {"id": "1 UNION SELECT username,password FROM users", "phase4": "sqli"}),
    ("xss", "GET", "/", {"q": "<script>alert(1)</script>", "phase4": "xss"}),
]


def main() -> int:
    EVID.mkdir(parents=True, exist_ok=True)
    results = []
    with httpx.Client(timeout=20, trust_env=False) as client:
        for name, method, path, query in CASES:
            final = {}
            task = {}
            for attempt in range(1, 3):
                response = client.post(
                    f"{API}/detection/tasks",
                    json={
                        "engine": "coraza",
                        "input_type": "http",
                        "http": {"method": method, "path": path, "query": query},
                    },
                )
                response.raise_for_status()
                task = response.json()
                deadline = time.time() + 30
                while time.time() < deadline:
                    final = client.get(f"{API}/detection/tasks/{task['task_id']}").json()
                    if final.get("status") in {"succeeded", "failed"}:
                        break
                    time.sleep(0.4)
                if final.get("status") == "succeeded":
                    break
                time.sleep(3)
            results.append(
                {
                    "case": name,
                    "task_id": task.get("task_id"),
                    "attempts": attempt,
                    "status": final.get("status"),
                    "http_status": (final.get("run_metadata") or {}).get("http_status"),
                    "error": final.get("error_message"),
                }
            )
    expected = all(
        (item["case"] == "normal" and item["http_status"] == 200)
        or (item["case"] != "normal" and item["http_status"] == 403)
        for item in results
    )
    payload = {"results": results, "expected": expected}
    (EVID / "coraza-status.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
