#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import subprocess
import time

import httpx

# Must match the lab control plane port, never the Docker Compose backend (:8000).
_API_PORT = os.environ.get("LAB_API_PORT", "8100")
API = f"http://127.0.0.1:{_API_PORT}/api/v1"
CURL = [
    "ip",
    "netns",
    "exec",
    "p3cli",
    "timeout",
    "6",
    "curl",
    "-sS",
    "-o",
    "/dev/null",
    "-w",
    "%{http_code}",
    "http://203.0.113.10/",
]


def curl_code() -> str:
    result = subprocess.run(CURL, capture_output=True, text=True, check=False, timeout=10)
    value = (result.stdout or "").strip()
    return value or "FAIL"


def wait_state(client: httpx.Client, policy_id: str, wanted: str, timeout: float = 20) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        response = client.get(f"{API}/policies/{policy_id}")
        response.raise_for_status()
        last = response.json()
        if last.get("state") == wanted:
            return last
        time.sleep(0.5)
    return last


def main() -> int:
    result: dict[str, object] = {"result": "FAIL"}
    with httpx.Client(timeout=10) as client:
        whitelist = client.post(
            f"{API}/policies",
            json={
                "name": "whitelist check",
                "action": "block",
                "ttl_seconds": 60,
                "reason": "whitelist must be rejected",
                "selector": {"src_ip": "10.10.1.1"},
            },
        )
        result["whitelist_http"] = whitelist.status_code
        if whitelist.status_code != 409:
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 1

        created = client.post(
            f"{API}/policies",
            json={
                "name": "api acceptance block",
                "action": "block",
                "ttl_seconds": 30,
                "reason": "phase3 acceptance API policy",
                "selector": {"src_ip": "10.10.1.2"},
            },
        )
        created.raise_for_status()
        policy = created.json()
        policy_id = policy["policy_id"]
        result["created_state"] = policy["state"]
        active = wait_state(client, policy_id, "active")
        result["active_state"] = active.get("state")
        result["blocked_curl"] = curl_code()

        revoked = client.post(f"{API}/policies/{policy_id}/revoke")
        revoked.raise_for_status()
        result["revoke_http"] = revoked.status_code
        final = wait_state(client, policy_id, "revoked")
        result["final_state"] = final.get("state")
        result["restored_curl"] = curl_code()

        enforcements = client.get(f"{API}/policies/{policy_id}/enforcements").json()
        result["enforcement_states"] = [item["state"] for item in enforcements["items"]]

        if (
            result["active_state"] == "active"
            and result["blocked_curl"] != "200"
            and result["final_state"] == "revoked"
            and result["restored_curl"] == "200"
            and "applied" in result["enforcement_states"]
            and "revoked" in result["enforcement_states"]
        ):
            result["result"] = "PASS"
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
