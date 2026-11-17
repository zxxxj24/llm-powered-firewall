#!/usr/bin/env python3
"""Phase-1 independent Coraza HTTP verification.

This script only uses the existing Compose Coraza service through the existing
backend task API.  It does not modify Coraza/CRS rules and does not claim that
the full gateway Web path exists.

The echo container's access log is captured from `docker logs`; a blocked
request must not appear there.
"""

from __future__ import annotations

import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs" / "evidence" / "phase1"
API = "http://127.0.0.1:8000/api/v1"


def echo_logs_since(start: str) -> str:
    result = subprocess.run(
        ["docker", "logs", "--since", start, "llm-firewall-echo"],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    return (result.stdout or "") + (result.stderr or "")


def wait_task(client: httpx.Client, task_id: str) -> dict:
    deadline = time.time() + 40
    last: dict = {}
    while time.time() < deadline:
        response = client.get(f"{API}/detection/tasks/{task_id}")
        response.raise_for_status()
        last = response.json()
        if last.get("status") in {"succeeded", "failed"}:
            return last
        time.sleep(0.5)
    return last


def task_events(client: httpx.Client, task_id: str) -> list[dict]:
    response = client.get(
        f"{API}/events",
        params={"detection_task_id": task_id, "page_size": 20},
    )
    response.raise_for_status()
    return response.json().get("items", [])


def build_case(case_id: str, category: str, expected: str, **spec) -> dict:
    spec.setdefault("query", {})
    spec["query"]["phase1_case"] = case_id
    return {
        "id": case_id,
        "category": category,
        "expected": expected,
        "http": spec,
    }


CASES = [
    build_case("normal-root", "normal", "allowed", method="GET", path="/"),
    build_case("normal-health", "normal", "allowed", method="GET", path="/health"),
    build_case("normal-products", "normal", "allowed", method="GET", path="/products", query={"page": "1"}),
    build_case(
        "normal-login",
        "normal",
        "allowed",
        method="POST",
        path="/api/login",
        json_body={"username": "alice", "password": "correct-horse"},
    ),
    build_case("normal-static", "normal", "allowed", method="GET", path="/static/app.js"),
    build_case(
        "sqli-bool",
        "sql_injection",
        "blocked",
        method="GET",
        path="/",
        query={"id": "1 AND 1=1"},
    ),
    build_case(
        "sqli-union",
        "sql_injection",
        "blocked",
        method="GET",
        path="/",
        query={"id": "1 UNION SELECT username,password FROM users"},
    ),
    build_case(
        "sqli-drop",
        "sql_injection",
        "blocked",
        method="GET",
        path="/",
        query={"id": "1'; DROP TABLE users;--"},
    ),
    build_case(
        "xss-script",
        "xss",
        "blocked",
        method="GET",
        path="/",
        query={"q": "<script>alert(1)</script>"},
    ),
    build_case(
        "xss-img",
        "xss",
        "blocked",
        method="GET",
        path="/",
        query={"q": "<img src=x onerror=alert(1)>"},
    ),
    build_case(
        "xss-svg",
        "xss",
        "blocked",
        method="GET",
        path="/",
        query={"q": '"><svg/onload=alert(1)>'},
    ),
    build_case(
        "cmdi-cat",
        "command_injection",
        "blocked",
        method="GET",
        path="/",
        query={"cmd": ";cat /etc/passwd"},
    ),
    build_case(
        "cmdi-whoami",
        "command_injection",
        "blocked",
        method="GET",
        path="/",
        query={"cmd": "|whoami"},
    ),
    build_case(
        "cmdi-id",
        "command_injection",
        "blocked",
        method="GET",
        path="/",
        query={"cmd": "$(id)"},
    ),
    build_case(
        "traversal-backslash",
        "path_traversal",
        "blocked",
        method="GET",
        path="/..%5c..%5cetc%5cpasswd",
    ),
    build_case(
        "traversal-encoded",
        "path_traversal",
        "blocked",
        method="GET",
        path="/%2e%2e/%2e%2e/etc/passwd",
    ),
    build_case(
        "traversal-slash",
        "path_traversal",
        "blocked",
        method="GET",
        path="/..%2f..%2fetc%2fpasswd",
    ),
]


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat()
    results: list[dict] = []
    with httpx.Client(timeout=15, trust_env=False) as client:
        health = client.get(f"{API}/health")
        health.raise_for_status()
        engines = client.get(f"{API}/detection/engines").json()
        coraza_status = next((item for item in engines if item.get("engine") == "coraza"), None)

        for case in CASES:
            payload = {
                "engine": "coraza",
                "input_type": "http",
                "http": case["http"],
            }
            created = client.post(f"{API}/detection/tasks", json=payload)
            if created.status_code != 202:
                results.append(
                    {
                        **case,
                        "task_status": "create_failed",
                        "http_status": None,
                        "event": None,
                        "error": created.text[:1000],
                    }
                )
                continue
            task = created.json()
            final = wait_task(client, task["task_id"])
            events = task_events(client, task["task_id"])
            event = events[0] if events else None
            normalized = (event or {}).get("normalized_data") or {}
            results.append(
                {
                    "id": case["id"],
                    "category": case["category"],
                    "expected": case["expected"],
                    "task_id": task["task_id"],
                    "task_status": final.get("status"),
                    "http_status": (final.get("run_metadata") or {}).get("http_status"),
                    "parsed_event_count": final.get("parsed_event_count"),
                    "alert_count": final.get("alert_count"),
                    "event_label": (event or {}).get("label"),
                    "outcome": normalized.get("outcome"),
                    "blocked": normalized.get("blocked"),
                    "rule_ids": normalized.get("rule_ids"),
                    "method": case["http"].get("method"),
                    "path": case["http"].get("path"),
                    "query": case["http"].get("query"),
                    "error": final.get("error_message"),
                }
            )

    # Docker named-pipe access is not available to this child process in the
    # sandbox.  The access log is captured separately with the harness
    # `capture_coraza_echo.ps1`, which runs in the normal shell context.
    logs = ""

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "api_health": health.json(),
        "coraza_engine": coraza_status,
        "requests_total": len(results),
        "results": results,
        "echo_access_log": "coraza_echo_access.log (captured separately; not checked by this process)",
    }
    (EVIDENCE / "coraza_http.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    # Build a compact TSV for the report.
    lines = [
        "id\tcategory\texpected\thttp_status\toutcome\tblocked\trule_ids\techo_seen",
    ]
    for item in results:
        case_id = item["id"]
        lines.append(
            "\t".join(
                [
                    case_id,
                    item["category"],
                    item["expected"],
                    str(item.get("http_status")),
                    str(item.get("outcome")),
                    str(item.get("blocked")),
                    ",".join(item.get("rule_ids") or []),
                    "not_captured",
                ]
            )
        )
    (EVIDENCE / "coraza_http.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")

    passed = 0
    for item in results:
        status = item.get("http_status")
        outcome = item.get("outcome")
        if item["expected"] == "allowed":
            ok = status == 200 and outcome == "allowed"
        else:
            ok = status == 403 and outcome == "blocked"
        item["verdict"] = "PASS" if ok else "FAIL"
        passed += 1 if ok else 0
    summary["passed"] = passed
    summary["failed"] = len(results) - passed
    (EVIDENCE / "coraza_http.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({"total": len(results), "passed": passed, "failed": len(results) - passed}))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
