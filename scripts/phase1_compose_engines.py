#!/usr/bin/env python3
"""Run the project's actual Compose Suricata/Zeek versions offline via the API."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence" / "phase1"
API = "http://127.0.0.1:8000/api/v1"


def wait_task(client: httpx.Client, task_id: str) -> dict:
    deadline = time.time() + 120
    last = {}
    while time.time() < deadline:
        response = client.get(f"{API}/detection/tasks/{task_id}")
        response.raise_for_status()
        last = response.json()
        if last.get("status") in {"succeeded", "failed"}:
            return last
        time.sleep(0.5)
    return last


def run_one(client: httpx.Client, engine: str, file_name: str, label: str) -> dict:
    payload = {"engine": engine, "input_type": "pcap", "pcap_file": file_name}
    response = client.post(f"{API}/detection/tasks", json=payload)
    response.raise_for_status()
    task = response.json()
    final = wait_task(client, task["task_id"])
    events = client.get(
        f"{API}/events", params={"detection_task_id": task["task_id"], "page_size": 100}
    ).json()
    raw_dir = ROOT / "data" / "raw" / engine / task["task_id"]
    result = {
        "label": label,
        "engine": engine,
        "pcap_file": file_name,
        "task_id": task["task_id"],
        "status": final.get("status"),
        "engine_version": final.get("engine_version"),
        "parsed_event_count": final.get("parsed_event_count"),
        "alert_count": final.get("alert_count"),
        "run_metadata": final.get("run_metadata"),
        "events_total": events.get("total"),
        "events": events.get("items", []),
        "raw_dir": str(raw_dir.relative_to(ROOT)) if raw_dir.exists() else None,
        "raw_files": sorted(path.name for path in raw_dir.iterdir()) if raw_dir.exists() else [],
    }
    (EVID / f"compose_{engine}_{label}.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return result


def main() -> int:
    EVID.mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=30, trust_env=False) as client:
        health = client.get(f"{API}/health")
        health.raise_for_status()
        engines = client.get(f"{API}/detection/engines").json()
        results = [
            run_one(client, "suricata", "phase2_mixed.pcap", "mixed"),
            run_one(client, "suricata", "phase2_tls.pcap", "tls"),
            run_one(client, "zeek", "phase2_mixed.pcap", "mixed"),
            run_one(client, "zeek", "phase2_tls.pcap", "tls"),
        ]
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "api_health": health.json(),
        "engines": engines,
        "results": results,
    }
    (EVID / "compose_engines_report.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps([{k: r[k] for k in ("label", "engine", "status", "engine_version", "alert_count", "parsed_event_count")} for r in results]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
