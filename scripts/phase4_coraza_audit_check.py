#!/usr/bin/env python3
"""Validate the platform classifier against real Coraza audit records already
produced by the existing Compose service."""

from __future__ import annotations

import json
from pathlib import Path

from backend.detection.adapters import parse_coraza

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence" / "phase4"


def main() -> int:
    candidates = []
    for raw_dir in sorted((ROOT / "data" / "raw" / "coraza").iterdir()):
        audit = raw_dir / "audit.log"
        if not raw_dir.is_dir() or not audit.is_file():
            continue
        records = []
        for line in audit.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                records.append(json.loads(line))
            except ValueError:
                continue
        if not records:
            continue
        record = records[0]
        transaction = record.get("transaction") or {}
        interrupted = bool(transaction.get("is_interrupted"))
        status = 403 if interrupted else 200
        parsed = parse_coraza(raw_dir, raw_dir.name, status, "GET", "/")
        event = parsed.events[0]
        candidates.append(
            {
                "task_id": raw_dir.name,
                "uri": (transaction.get("request") or {}).get("uri"),
                "interrupted": interrupted,
                "http_status": status,
                "action": event.action,
                "confidence": event.confidence,
                "decision_route": event.decision_route,
                "rule_ids": (event.normalized_data or {}).get("rule_ids"),
            }
        )
    normal = [item for item in candidates if not item["interrupted"] and not item["rule_ids"]]
    alert_only = [item for item in candidates if not item["interrupted"] and item["rule_ids"]]
    attack = [item for item in candidates if item["interrupted"]]
    payload = {
        "clean_normal_count": len(normal),
        "alert_only_count": len(alert_only),
        "attack_count": len(attack),
        "normal_record": all(item["decision_route"] == "record" for item in normal),
        "alert_only_review": all(item["decision_route"] == "llm_review" for item in alert_only),
        "attack_auto_block_and_403": all(
            item["decision_route"] == "auto_block" and item["http_status"] == 403 for item in attack
        ),
        "samples": candidates[:3] + attack[:2],
    }
    EVID.mkdir(parents=True, exist_ok=True)
    (EVID / "coraza-routing.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(payload, ensure_ascii=False))
    return (
        0
        if payload["normal_record"]
        and payload["alert_only_review"]
        and payload["attack_auto_block_and_403"]
        else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
