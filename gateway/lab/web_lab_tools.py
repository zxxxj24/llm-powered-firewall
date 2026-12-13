"""Compose and log helpers shared by the two Web Lab probes."""

import json
import subprocess
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent


def compose(*args: str, rate_limit: bool = False, review: bool = False) -> str:
    command = ["docker", "compose", "-f", str(LAB_DIR / "compose.web-waf.yml")]
    if rate_limit or review:
        command.extend(("-f", str(LAB_DIR / "compose.web-rate-limit.yml")))
    if review:
        command.extend(("-f", str(LAB_DIR / "compose.web-review.yml")))
    return subprocess.check_output([*command, *args], encoding="utf-8", timeout=20)


def waf_port(*, rate_limit: bool = False, review: bool = False) -> int:
    published = compose("port", "coraza", "8080", rate_limit=rate_limit, review=review)
    host, port = published.strip().rsplit(":", 1)
    if host != "127.0.0.1":
        raise SystemExit(f"Expected the WAF lab on IPv4 loopback, got {host}")
    return int(port)


def json_lines(output: str) -> list[dict]:
    return [json.loads(line) for line in output.splitlines() if line.startswith("{")]


def request_ids(headers: dict) -> list[str]:
    return next((values for name, values in headers.items() if name.lower() == "x-request-id"), [])
