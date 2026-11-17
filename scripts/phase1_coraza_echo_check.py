#!/usr/bin/env python3
"""Correlate Coraza verdicts with the echo container's access log."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence" / "phase1"


def main() -> int:
    report = json.loads((EVID / "coraza_http.json").read_text(encoding="utf-8"))
    log = (EVID / "coraza_echo_access.log").read_text(encoding="utf-8", errors="replace")
    checks = []
    for item in report["results"]:
        marker = f"phase1_case={item['id']}"
        seen = marker in log
        expected_seen = item["expected"] == "allowed"
        checks.append(
            {
                "id": item["id"],
                "category": item["category"],
                "expected": item["expected"],
                "http_status": item["http_status"],
                "outcome": item["outcome"],
                "echo_seen": seen,
                "target_check": "PASS" if seen == expected_seen else "FAIL",
            }
        )
    payload = {
        "checks": checks,
        "normal_seen": sum(1 for item in checks if item["expected"] == "allowed" and item["echo_seen"]),
        "blocked_seen": sum(1 for item in checks if item["expected"] == "blocked" and item["echo_seen"]),
        "target_check_passed": sum(1 for item in checks if item["target_check"] == "PASS"),
        "target_check_failed": sum(1 for item in checks if item["target_check"] == "FAIL"),
    }
    (EVID / "coraza_target_check.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(payload, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
