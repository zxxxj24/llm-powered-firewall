"""Replay one labelled, harmless session manifest against three isolated policy configurations."""

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from decimal import Decimal
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener
from uuid import uuid4

from web_lab_tools import LAB_DIR, json_lines, request_ids

FILES = ("compose.web-waf.yml", "compose.web-rate-limit.yml", "compose.web-review.yml")
ARMS = {
    "waf": ("off", "stub"),
    "threshold": ("enforce", "threshold"),
    "llm": ("enforce", "deepseek"),
}
PRICE_SOURCE = "https://api-docs.deepseek.com/quick_start/pricing"
PRICE_DATE = "2026-12-03"
FLASH_RATES = {
    "off_peak": ("0.003", "0.15", "0.60"),
    "peak": ("0.006", "0.30", "1.20"),
}
STAGGER_SECONDS = 1.2
BURST_AT_SECONDS = 6
RECOVERY_AT_SECONDS = 22
BURST = 8


class Lab:
    def __init__(self, run_id, arm, key):
        self.project = f"web-compare-{run_id}-{arm}"
        self.env = os.environ.copy()
        mode, provider = ARMS[arm]
        self.env.update(
            WEB_WAF_PORT="0", SERVICE_DETERMINISTIC_LIMITS="false",
            WEB_LAB_CONTROL_TTL_SECONDS="12", WEB_REVIEW_MODE=mode,
            WEB_REVIEW_PROVIDER=provider, WEB_REVIEW_MODEL="deepseek-flash" if arm == "llm" else "",
            WEB_REVIEW_BASE_URL="", WEB_REVIEW_API_KEY=key if arm == "llm" else "",
            WEB_REVIEW_MODEL_TIMEOUT="4",
        )

    def compose(self, *args, timeout=60):
        command = ["docker", "compose", "-p", self.project]
        for path in FILES:
            command.extend(("-f", str(LAB_DIR / path)))
        return subprocess.check_output(
            [*command, *args], env=self.env, encoding="utf-8", timeout=timeout,
        )

    def api(self, path):
        return json.loads(self.compose(
            "exec", "-T", "policy-center", "python", "-c",
            "import sys,urllib.request; "
            "print(urllib.request.urlopen('http://127.0.0.1:8000/api/v1/' + sys.argv[1], timeout=2)"
            ".read().decode())", path,
        ))

    def logs(self, service):
        return json_lines(self.compose("logs", "--no-color", "--no-log-prefix", service))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def replay(port, scenario, start):
    time.sleep(max(0, start - time.monotonic()))
    opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
    requests = []

    def send(path, phase, marker=False, method="GET"):
        request_id = str(uuid4())
        request = Request(
            f"http://127.0.0.1:{port}{path}", method=method,
            data=b"" if method == "POST" else None,
            headers={
                "Host": f"localhost:{port}", "X-Request-ID": request_id,
                "User-Agent": "Nikto" if marker else "WebComparisonLab/1.0",
            },
        )
        started = time.monotonic()
        try:
            response = opener.open(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            response.read()
            elapsed_ms = round((time.monotonic() - started) * 1000, 3)
            return {"phase": phase, "request_id": request_id, "status": response.code, "ms": elapsed_ms}

    require(send("/lab/session", "setup", method="POST")["status"] == 200, "Session setup failed")
    for _ in range(scenario["warmup"]):
        requests.append(send("/probe", "warmup"))
    if scenario.get("waf_marker"):
        requests.append(send("/probe", "waf_test", marker=True))
    for name in scenario["missing"]:
        requests.append(send(f"/lab/resource/{name}", "signal"))
    anchor = time.monotonic()
    time.sleep(max(0, anchor + BURST_AT_SECONDS - time.monotonic()))
    for _ in range(BURST):
        requests.append(send("/probe", "burst"))
    time.sleep(max(0, anchor + RECOVERY_AT_SECONDS - time.monotonic()))
    requests.append(send("/probe", "recovery"))
    return {"case": scenario["id"], "label": scenario["label"], "requests": requests}


def timestamp(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def elapsed_ms(start, end):
    return round((timestamp(end) - timestamp(start)).total_seconds() * 1000, 3) if start and end else None


def p95(values):
    values = sorted(value for value in values if value is not None)
    return values[math.ceil(len(values) * 0.95) - 1] if values else None


def collect(lab, sessions, arm):
    [edge, target, audit] = [
        lab.logs("coraza"), lab.logs("service-demo"),
        json_lines(lab.compose("exec", "-T", "coraza", "cat", "/var/log/coraza/audit.log")),
    ]
    edge_status = {}
    for entry in edge:
        for request_id in request_ids(entry.get("request", {}).get("headers", {})):
            require(request_id not in edge_status, "Duplicate ingress request ID")
            edge_status[request_id] = entry["status"]
    handled = {row.get("request_id") for row in target if row.get("event") in ("probe_handled", "resource_handled")}
    limited = {row.get("request_id") for row in target if row.get("event") == "rate_limited"}
    interruptions = {
        request_id for entry in audit if (tx := entry["transaction"])["is_interrupted"]
        for request_id in request_ids(tx["request"]["headers"])
    }
    rows = lab.api("analysis/requests?contract_version=decision-v2&limit=100")["items"]
    reviews = {}
    for row in rows:
        detail = lab.api(f"analysis/requests/{row['analysis_id']}")
        require(detail["status"] in ("completed", "failed", "skipped"), "Unfinished review at evaluation cut-off")
        reviews[detail["anchor_request_id"]] = detail

    for session in sessions:
        session["waf_403"] = []
        session["limited_429"] = []
        session["review"] = None
        for request in session["requests"]:
            rid, status = request["request_id"], request["status"]
            require(edge_status.get(rid) == status, f"Ingress evidence mismatch for {rid}")
            require(status in (200, 403, 404, 429), f"Unexpected HTTP result {status}")
            if status == 403:
                require(rid in interruptions and rid not in handled, f"Unverified WAF rejection {rid}")
                session["waf_403"].append(rid)
            elif status == 429:
                require(rid in limited and rid not in handled, f"Unverified rate limit {rid}")
                session["limited_429"].append(rid)
            else:
                require(rid in handled, f"Missing target handler evidence for {rid}")
            if rid in reviews:
                require(session["review"] is None, f"Duplicate review for {session['case']}")
                session["review"] = reviews.pop(rid)
            if request["phase"] == "recovery":
                require(status == 200, f"Session {session['case']} did not recover")
        review = session["review"]
        if session["limited_429"]:
            require(
                arm != "waf" and review and review["first_limited_request_id"] in session["limited_429"]
                and review["restored_request_id"] in {r["request_id"] for r in session["requests"] if r["phase"] == "recovery"},
                f"Control or recovery evidence missing for {session['case']}",
            )
        if review and review["inference"]:
            require(review["inference"]["provider"] == ARMS[arm][1], "Incorrect inference provider")
    require(not reviews, "Found reviews outside the manifest")
    require(not rows if arm == "waf" else bool(rows), f"Incorrect review switch for {arm}")
    return sessions


def cost_usd(row):
    inference = row["inference"]
    usage = inference["usage"]
    if row["model"] != "deepseek-flash" or not usage or usage["cached_input_tokens"] is None:
        return None
    started = timestamp(inference["started_at"]).astimezone(timezone.utc)
    peak = started.isoweekday() <= 5 and (1 <= started.hour < 4 or 6 <= started.hour < 10)
    cached, uncached, output = map(Decimal, FLASH_RATES["peak" if peak else "off_peak"])
    hit = usage["cached_input_tokens"]
    return (hit * cached + (usage["input_tokens"] - hit) * uncached + usage["output_tokens"] * output) / 1_000_000


def metrics(sessions, baseline):
    harmful = [s for s in sessions if s["label"] == "harmful"]
    normal = [s for s in sessions if s["label"] == "normal"]
    reviews = [s["review"] for s in sessions if s["review"]]
    calls = [r for r in reviews if r["inference"] and r["inference"]["provider"] == "deepseek"]
    priced = [value for row in calls if (value := cost_usd(row)) is not None]
    controlled = {s["case"] for s in harmful if s["waf_403"] or s["limited_429"]}
    return {
        "sessions": len(sessions), "harmful_sessions": len(harmful), "normal_sessions": len(normal),
        "harmful_controlled": len(controlled),
        "additional_harmful": len(controlled - baseline),
        "normal_rate_limited": sum(bool(s["limited_429"]) for s in normal),
        "normal_waf_rejected": sum(bool(s["waf_403"]) for s in normal),
        "request_p95_ms": p95(r["ms"] for s in sessions for r in s["requests"]),
        "review_p95_ms": p95(elapsed_ms(r["created_at"], r["decided_at"]) for r in reviews),
        "first_limit_p95_ms": p95(elapsed_ms(r["created_at"], r["first_limited_at"]) for r in reviews),
        "reviews": len(reviews), "cloud_calls": len(calls),
        "cloud_timeouts": sum(r["failure_reason"] == "model_timeout" for r in calls),
        "cloud_priced_calls": len(priced),
        "input_tokens_reported": sum(r["inference"]["usage"]["input_tokens"] for r in calls if r["inference"]["usage"]),
        "output_tokens_reported": sum(r["inference"]["usage"]["output_tokens"] for r in calls if r["inference"]["usage"]),
        "cloud_cost_usd": float(sum(priced)) if len(priced) == len(calls) else None,
        "known_cloud_cost_usd": float(sum(priced)),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-stdin", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.absolute()
    key = (sys.stdin.read(4096) if args.key_stdin else os.environ.get("WEB_REVIEW_API_KEY", "")).strip()
    require(key, "Set WEB_REVIEW_API_KEY or use --key-stdin")
    manifest = (LAB_DIR / "web-evaluation-sessions.json").read_bytes()
    dataset = json.loads(manifest)
    run_id = uuid4().hex[:8]
    results = {}
    baseline = set()
    for arm in ARMS:
        lab = Lab(run_id, arm, key)
        print(f"Running {arm} against {len(dataset['sessions'])} labelled sessions", file=sys.stderr, flush=True)
        try:
            services = ("coraza",) if arm == "waf" else ()
            lab.compose("up", "--build", "--detach", "--wait", "--wait-timeout", "55", *services, timeout=150)
            host, port = lab.compose("port", "coraza", "8080").strip().rsplit(":", 1)
            require(host == "127.0.0.1", "Evaluation must use loopback")
            start = time.monotonic() + 0.25
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(dataset["sessions"])) as executor:
                jobs = [executor.submit(replay, int(port), scenario, start + index * STAGGER_SECONDS)
                        for index, scenario in enumerate(dataset["sessions"])]
                sessions = [job.result() for job in jobs]
            time.sleep(0.8)
            sessions = collect(lab, sessions, arm)
            if arm == "waf":
                baseline = {s["case"] for s in sessions if s["label"] == "harmful" and s["waf_403"]}
            results[arm] = {"metrics": metrics(sessions, baseline), "sessions": sessions}
        finally:
            lab.compose("down", "--volumes")
        print(f"{arm}: {json.dumps(results[arm]['metrics'])}", file=sys.stderr, flush=True)
    report = {
        "report_version": "web-comparison-v1", "status": "PASS", "run_id": run_id,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "dataset_version": dataset["version"], "dataset_source": dataset["source"],
        "dataset_sha256": hashlib.sha256(manifest).hexdigest(),
        "fixed_rule": "At least four distinct missing paths and at most one successful request in the frozen window",
        "schedule": {"session_stagger_s": STAGGER_SECONDS, "test_burst_after_s": BURST_AT_SECONDS,
                     "test_burst_requests": BURST, "recovery_probe_after_s": RECOVERY_AT_SECONDS},
        "confidence_scope": "Synthetic Lab cases. No production accuracy estimate.",
        "price_source": PRICE_SOURCE, "price_snapshot_date": PRICE_DATE,
        "cost_basis": "USD estimate from reported tokens and published DeepSeek Flash rates; weekday peak bands in UTC.",
        "arms": results,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temporary.replace(output)
    print(output)


if __name__ == "__main__":
    main()
