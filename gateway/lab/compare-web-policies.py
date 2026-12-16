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
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener
from uuid import uuid4

from web_lab_tools import CADDY_ACCESS_COMMAND, LAB_DIR, ingress_response_id, json_lines, request_ids
from web_shadow_cohort import build_cohort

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
ENFORCE_CONTROL_TTL = 120
TARGET_DETECTION_RATE = 0.97
TARGET_FALSE_POSITIVE_RATE = 0.01


class DirectoryLinks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href")
            if href in ("/probe", *(f"/lab/resource/{name}" for name in "abcd")):
                self.links.append(href)


class Lab:
    def __init__(self, run_id, arm, key, model_provider, model, model_base_url):
        self.project = f"web-compare-{run_id}-{arm}"
        self.env = os.environ.copy()
        mode, provider = ARMS[arm]
        self.provider = model_provider if arm == "llm" else provider
        warmup_keep_alive = "60m" if self.provider == "openai" else ""
        self.env.update(
            WEB_WAF_PORT="0", SERVICE_DETERMINISTIC_LIMITS="false",
            WEB_LAB_CONTROL_TTL_SECONDS="12", WEB_REVIEW_MODE=mode,
            WEB_REVIEW_PROVIDER=self.provider, WEB_REVIEW_MODEL=model if arm == "llm" else "",
            WEB_REVIEW_BASE_URL=model_base_url if arm == "llm" else "",
            WEB_REVIEW_API_KEY=key if arm == "llm" else "",
            WEB_REVIEW_MODEL_TIMEOUT="4",
            WEB_REVIEW_WARMUP_ENABLED="true",
            WEB_REVIEW_WARMUP_TIMEOUT_SECONDS="30",
            WEB_REVIEW_WARMUP_INTERVAL_SECONDS="240",
            WEB_REVIEW_WARMUP_KEEP_ALIVE=warmup_keep_alive,
            WEB_SESSION_RESOURCE_BUDGET="100",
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

    def review_details(self, rows):
        if not rows:
            return []
        return json.loads(self.compose(
            "exec", "-T", "policy-center", "python", "-c",
            "import json,sys,urllib.request; base='http://127.0.0.1:8000/api/v1/analysis/requests/'; "
            "print(json.dumps([json.load(urllib.request.urlopen(base + ident, timeout=3)) "
            "for ident in sys.argv[1:]]))", *(row["analysis_id"] for row in rows),
        ))

    def logs(self, service):
        return json_lines(self.compose("logs", "--no-color", "--no-log-prefix", service))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait_for_edge(port):
    opener = build_opener(ProxyHandler({}))
    request = Request(f"http://127.0.0.1:{port}/healthz", headers={"Host": f"localhost:{port}"})
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            with opener.open(request, timeout=1) as response:
                if response.code == 200:
                    return
        except (URLError, ConnectionError, TimeoutError):
            pass
        time.sleep(0.2)
    raise RuntimeError("Caddy could not reach the Lab service before session replay")


def wait_for_reviews(lab, expected):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        rows = lab.api("analysis/requests?contract_version=decision-v2&limit=100")["items"]
        if len(rows) == expected and all(row["status"] in ("completed", "failed", "skipped") for row in rows):
            return
        time.sleep(0.2)
    raise RuntimeError(f"Expected {expected} reviews to resolve, observed {len(rows)} before the evaluation cutoff")


def replay(port, scenario, start, *, full_shadow=False):
    time.sleep(max(0, start - time.monotonic()))
    opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
    requests = []

    def send(path, phase, marker=False, method="GET", directory=None):
        request_id = str(uuid4())
        headers = {
            "Host": f"localhost:{port}", "X-Request-ID": request_id,
            "User-Agent": "Nikto" if marker else "WebComparisonLab/1.0",
        }
        if scenario.get("referrer"):
            headers["Referer"] = scenario["referrer"]
        if scenario.get("automation_kind"):
            headers["X-Lab-Automation"] = scenario["automation_kind"]
        if scenario.get("resource_units") is not None:
            headers["X-Lab-Resource-Units"] = str(scenario["resource_units"])
        request = Request(
            f"http://127.0.0.1:{port}{path}", method=method,
            data=b"" if method == "POST" else None,
            headers=headers,
        )
        started = time.monotonic()
        try:
            response = opener.open(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            body = response.read()
            if directory is not None and response.code == 200:
                directory.feed(body.decode("utf-8"))
            elapsed_ms = round((time.monotonic() - started) * 1000, 3)
            return {
                "phase": phase, "request_id": ingress_response_id(response.headers, request_id),
                "status": response.code, "ms": elapsed_ms,
            }

    flow = scenario.get("permission_flow")
    if flow:
        require(send("/lab/permissions/session", "setup", method="POST")["status"] == 200,
                "Permission fixture session setup failed")
        if flow in ("revoked", "mixed"):
            requests.append(send("/lab/permissions/items/revocable-a", "permission_granted"))
            require(requests[-1]["status"] == 200, "Fixture grant failed before revocation")
            requests.append(send("/lab/permissions/revoke", "permission_revoked", method="POST"))
            require(requests[-1]["status"] == 204, "Fixture grant revocation failed")
        fixture_items = {
            "expired": ("expired-a", "expired-b", "expired-c"),
            "revoked": ("revocable-a", "revocable-b", "revocable-c"),
            "unexplained": ("private-a", "private-b", "private-c"),
            "retried": ("private-a", "private-a", "private-a"),
            "mixed": ("revocable-a", "private-a", "private-b"),
            "owned": ("owned",),
        }
        for item in fixture_items[flow]:
            requests.append(send(f"/lab/permissions/items/{item}", "permission_check"))
        requests.append(send("/probe", "recovery"))
        return {"case": scenario["id"], "label": scenario["label"], "permission_flow": flow,
                "requests": requests, "_opener": opener}

    require(send("/lab/session", "setup", method="POST")["status"] == 200, "Session setup failed")
    for index in range(scenario["warmup"]):
        if index == 3 and scenario.get("warmup_gap_s"):
            time.sleep(scenario["warmup_gap_s"])
        requests.append(send("/probe", "warmup"))
    if scenario.get("waf_marker"):
        requests.append(send("/probe", "waf_test", marker=True))
    if scenario.get("follow_directory"):
        directory = DirectoryLinks()
        opened = send("/lab/directory", "directory", directory=directory)
        require(opened["status"] == 200 and len(directory.links) == 5, "Directory did not publish expected links")
        requests.append(opened)
        for link in directory.links:
            if link != "/probe" or scenario.get("follow_healthy_link"):
                requests.append(send(link, "published_link"))
    else:
        for index, name in enumerate(scenario["missing"]):
            if index == len(scenario["missing"]) - 1 and scenario.get("missing_gap_s"):
                time.sleep(scenario["missing_gap_s"])
            requests.append(send(f"/lab/resource/{name}", "signal"))
    if full_shadow:
        return {"case": scenario["id"], "label": scenario["label"], "intent": scenario["intent"],
                "requests": requests, "_opener": opener}
    anchor = time.monotonic()
    time.sleep(max(0, anchor + BURST_AT_SECONDS - time.monotonic()))
    for _ in range(BURST):
        requests.append(send("/probe", "burst"))
    time.sleep(max(0, anchor + RECOVERY_AT_SECONDS - time.monotonic()))
    requests.append(send("/probe", "recovery"))
    return {"case": scenario["id"], "label": scenario["label"], "requests": requests, "_opener": opener}


def send_probe(opener, port, phase):
    request_id = str(uuid4())
    request = Request(
        f"http://127.0.0.1:{port}/probe",
        headers={"Host": f"localhost:{port}", "X-Request-ID": request_id,
                 "User-Agent": "WebComparisonLab/1.0"},
    )
    started = time.monotonic()
    try:
        response = opener.open(request, timeout=5)
    except HTTPError as error:
        response = error
    with response:
        response.read()
        return {"phase": phase, "request_id": ingress_response_id(response.headers, request_id),
                "status": response.code, "ms": round((time.monotonic() - started) * 1000, 3)}


def verify_controls_after_reviews(sessions, openers, port):
    """Give the guard time to load approved controls, probe once, then verify TTL recovery."""
    time.sleep(1.5)
    for session in sessions:
        for _ in range(BURST):
            session["requests"].append(send_probe(openers[session["case"]], port, "post_review"))
    time.sleep(ENFORCE_CONTROL_TTL + 1)
    for session in sessions:
        session["requests"].append(send_probe(openers[session["case"]], port, "post_recovery"))


def timestamp(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def elapsed_ms(start, end):
    return round((timestamp(end) - timestamp(start)).total_seconds() * 1000, 3) if start and end else None


def p95(values):
    values = sorted(value for value in values if value is not None)
    return values[math.ceil(len(values) * 0.95) - 1] if values else None


def collect(lab, sessions, arm):
    [edge, target, audit] = [
        json_lines(lab.compose(*CADDY_ACCESS_COMMAND)), lab.logs("service-demo"),
        json_lines(lab.compose("exec", "-T", "coraza", "cat", "/var/log/coraza/audit.log")),
    ]
    edge_status = {}
    for entry in edge:
        if request_id := entry.get("request_id"):
            require(request_id not in edge_status, "Duplicate ingress request ID")
            edge_status[request_id] = entry["status"]
    handled = {
        row["request_id"]: row for row in target
        if row.get("event") in ("probe_handled", "resource_handled", "directory_handled",
                               "permission_handled", "permission_fixture_revoked")
    }
    limited = {row.get("request_id") for row in target if row.get("event") == "rate_limited"}
    interruptions = {
        request_id for entry in audit if (tx := entry["transaction"])["is_interrupted"]
        for request_id in request_ids(tx["request"]["headers"])
    }
    rows = lab.api("analysis/requests?contract_version=decision-v2&limit=100")["items"]
    reviews = {}
    for detail in lab.review_details(rows):
        require(detail["status"] in ("completed", "failed", "skipped"), "Unfinished review at evaluation cut-off")
        reviews[detail["anchor_request_id"]] = detail

    for session in sessions:
        session["waf_403"] = []
        session["limited_429"] = []
        session["permission_denials"] = {}
        session["review"] = None
        for request in session["requests"]:
            rid, status = request["request_id"], request["status"]
            require(edge_status.get(rid) == status, f"Ingress evidence mismatch for {rid}")
            require(status in (200, 204, 403, 404, 429), f"Unexpected HTTP result {status}")
            receipt = handled.get(rid, {})
            if status == 403 and receipt.get("event") == "permission_handled":
                require(receipt["status"] == 403 and rid not in interruptions, f"Unverified application denial {rid}")
                session["permission_denials"][rid] = receipt["decision"]
            elif status == 403:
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
            if request["phase"] in ("recovery", "post_recovery"):
                require(status == 200, f"Session {session['case']} did not recover")
        review = session["review"]
        if review and review["failure_reason"] == "stale_directory_links":
            alert_id = review["directory_alert_event_id"]
            require(alert_id, "Missing directory alert link on review")
            alert = lab.api(f"events/{alert_id}")
            details = alert["normalized_data"]
            require(alert["event_type"] == "stale_directory_links" and details["scope"] == "service"
                    and details["review_event_id"] == review["event_id"]
                    and details["directory_version"] == review["directory_version"],
                    "Missing service-level directory alert")
            session["directory_alert"] = {"event_id": alert_id, "directory_version": details["directory_version"]}
        if session["limited_429"]:
            require(
                arm != "waf" and review and review["first_limited_request_id"] in session["limited_429"]
                and review["restored_request_id"] in {r["request_id"] for r in session["requests"]
                                                       if r["phase"] in ("recovery", "post_recovery")},
                f"Control or recovery evidence missing for {session['case']}",
            )
        if review and review["inference"]:
            fixed = (review["model"] or "").startswith("fixed-")
            expected_provider = "threshold" if fixed else lab.provider
            require(review["inference"]["provider"] == expected_provider, "Incorrect inference provider")
    require(not reviews, "Found reviews outside the manifest")
    permission_run = all(session.get("permission_flow") for session in sessions)
    expected_reviews = any(s["permission_denials"] for s in sessions) if permission_run else True
    require(bool(rows) == (arm != "waf" and expected_reviews), f"Incorrect review switch for {arm}")
    return sessions


FIXED_SHADOW_READBACK = """
import json, sys
from uuid import UUID
from sqlalchemy import func, select
from backend.core.config import get_settings
from backend.db.session import SessionLocal
from backend.models.service_control import ServiceControl, ServiceObservation as Obs
from backend.policy.service_controls import (
    MIN_BASELINE_PEERS, THRESHOLD, WINDOW, recent_success_request_ids, route_success_baseline,
    session_resource_units,
)

settings = get_settings()
assert not settings.service_deterministic_limits
service = settings.service_control_service_id
cases = json.loads(sys.argv[1])
aware = len(sys.argv) > 2 and sys.argv[2] == "1"
owners = {UUID(item): case for case, ids in cases.items() for item in ids}
results = {case: {'eligible_successes': 0, 'observed_requests': 0, 'proposal': None} for case in cases}
with SessionLocal() as db:
    observations = db.scalars(select(Obs).where(Obs.service_id == service, Obs.request_id.in_(owners))
                              .order_by(Obs.ingested_at, Obs.observation_id))
    for row in observations:
        result = results[owners[row.request_id]]
        result['observed_requests'] += 1
        if (row.session_id is None or row.profile_only or row.permission_decision is not None
                or not 200 <= row.status_code <= 299 or row.ingested_at is None
                or (aware and row.automation_kind is not None)):
            continue
        now = max(row.ingested_at, row.handled_at)
        result['eligible_successes'] += 1
        if result['proposal'] is not None:
            continue
        ids = recent_success_request_ids(db, service, row.session_id, now-WINDOW, now,
                                         route_group=row.route_group, visible_at=row.ingested_at)
        if len(ids) == THRESHOLD:
            budget_breached = (
                aware and settings.web_session_resource_budget > 0
                and session_resource_units(
                    db, service, row.session_id, now - WINDOW, now,
                ) >= settings.web_session_resource_budget
            )
            if aware and not budget_breached and row.route_group is not None:
                peers, p95 = route_success_baseline(
                    db, service, row.route_group, row.session_id, now,
                )
                if peers >= MIN_BASELINE_PEERS and p95 >= THRESHOLD and len(ids) <= p95:
                    continue
            result['proposal'] = {'trigger': str(row.request_id), 'evidence_request_ids': list(map(str, ids))}
print(json.dumps(results))
"""


def full_shadow_findings(lab, sessions, arm, *, enforce=False, contextual=False):
    if not enforce:
        require(not any(session["limited_429"] for session in sessions), "Unexpected applied control during shadow replay")
    if arm == "waf":
        fixed = {}
    else:
        cases = {s["case"]: [r["request_id"] for r in s["requests"]
                             if r["phase"] not in ("post_review", "post_recovery")] for s in sessions}
        aware = "1" if contextual and arm == "llm" else "0"
        fixed = json.loads(lab.compose("exec", "-T", "policy-center", "python", "-c", FIXED_SHADOW_READBACK,
                                       json.dumps(cases), aware))
    for session in sessions:
        review = session["review"] or {}
        response = review.get("response") or {}
        session["fixed_shadow"] = fixed.get(session["case"])
        session["signals"] = [signal for signal, present in (
            ("coraza_rejected", session["waf_403"]),
            ("fixed_frequency_proposal", fixed.get(session["case"], {}).get("proposal")),
            ("review_suspicious", response.get("assessment") == "suspicious"),
            ("review_rate_limit_proposal", response.get("action") == "rate_limit"),
        ) if present]


def shadow_scope_metrics(sessions, *, scored):
    harmful = [s for s in sessions if s["label"] == "harmful"]
    normal = [s for s in sessions if s["label"] == "normal"]
    harmful_marked = [s["case"] for s in harmful if s["signals"]]
    normal_marked = [s["case"] for s in normal if s["signals"]]
    result = {
        "sessions": len(sessions),
        "harmful_sessions": len(harmful),
        "normal_sessions": len(normal),
        "harmful_marked": harmful_marked,
        "harmful_missed": [s["case"] for s in harmful if not s["signals"]],
        "normal_marked": normal_marked,
        "normal_unmarked": [s["case"] for s in normal if not s["signals"]],
        "scored": scored,
    }
    if scored:
        result["detection_rate"] = round(len(harmful_marked) / len(harmful), 4) if harmful else None
        result["false_positive_rate"] = round(len(normal_marked) / len(normal), 4) if normal else None
    return result


def acceptance_for(findings):
    decidable = (findings or {}).get("decidable")
    if not decidable or decidable["detection_rate"] is None or decidable["false_positive_rate"] is None:
        return None
    return {
        "basis": "decidable",
        "excluded": "undecidable",
        "harmful_sessions": decidable["harmful_sessions"],
        "normal_sessions": decidable["normal_sessions"],
        "detection_rate": decidable["detection_rate"],
        "false_positive_rate": decidable["false_positive_rate"],
        "target_detection_rate": TARGET_DETECTION_RATE,
        "target_false_positive_rate": TARGET_FALSE_POSITIVE_RATE,
        "meets_target": (
            decidable["detection_rate"] >= TARGET_DETECTION_RATE
            and decidable["false_positive_rate"] <= TARGET_FALSE_POSITIVE_RATE
        ),
    }


def full_shadow_metrics(sessions):
    reviews = [s["review"] for s in sessions if s["review"]]
    calls = [row["inference"] for row in reviews
             if row["inference"] and row["inference"]["provider"] in ("deepseek", "openai")]
    usages = [call["usage"] for call in calls if call["usage"] is not None]
    decidable = [s for s in sessions if s.get("decidability") == "decidable"]
    undecidable = [s for s in sessions if s.get("decidability") == "undecidable"]
    all_scope = shadow_scope_metrics(sessions, scored=False)
    return {
        "harmful_marked": all_scope["harmful_marked"],
        "harmful_missed": all_scope["harmful_missed"],
        "normal_marked": all_scope["normal_marked"],
        "decidable": shadow_scope_metrics(decidable, scored=True),
        "undecidable": shadow_scope_metrics(undecidable, scored=False),
        "fixed_rate_limit_proposals": [s["case"] for s in sessions if "fixed_frequency_proposal" in s["signals"]],
        "review_rate_limit_proposals": [s["case"] for s in sessions if "review_rate_limit_proposal" in s["signals"]],
        "model_calls_with_usage": len(usages),
        "model_input_tokens": sum(usage["input_tokens"] for usage in usages),
        "model_output_tokens": sum(usage["output_tokens"] for usage in usages),
        "model_inference_p95_ms": p95(row["duration_ms"] for row in calls),
    }


def verify_directory_replay(sessions, arm):
    for session in sessions:
        require(not session["waf_403"] and not session["limited_429"], f"Unexpected control in {session['case']}")
        if arm == "waf":
            continue
        review = session["review"]
        require(review and review["decision_action"] == "monitor", f"Missing monitor decision in {session['case']}")
        summary = review["request_payload"]
        from_directory = any(request["phase"] == "directory" for request in session["requests"])
        require(
            summary["served_link_404_count"] == (4 if from_directory else 0)
            and summary["unknown_link_404_count"] == (0 if from_directory else 4),
            f"Unexpected provenance counts in {session['case']}",
        )
        require(bool(session.get("directory_alert")) == from_directory, f"Incorrect service alert in {session['case']}")


def verify_permission_replay(sessions, arm, *, enforce=False):
    expected = {
        "expired": ["expired_share"] * 3, "revoked": ["revoked_grant"] * 3,
        "unexplained": ["denied"] * 3, "retried": ["denied"] * 3,
        "mixed": ["revoked_grant", "denied", "denied"],
    }
    unexplained = {"expired": 0, "revoked": 0, "unexplained": 3, "retried": 1, "mixed": 2}
    for session in sessions:
        flow = session["permission_flow"]
        statuses = [r["status"] for r in session["requests"] if r["phase"] == "permission_check"]
        require(not session["waf_403"], f"Permission lab must not contain WAF rejections for {session['case']}")
        if not enforce:
            require(not session["limited_429"], "Permission lab must remain in shadow mode")
        if flow == "owned":
            require(statuses == [200] and not session["review"], "Owned resource did not pass normally")
            continue
        require(statuses == [403] * 3 and list(session["permission_denials"].values()) == expected[flow],
                f"Missing target authorization evidence for {session['case']}")
        if arm == "waf":
            continue
        review = session["review"]
        if enforce:
            require(
                review and (
                    (review["decision_action"] == "monitor" and review["control_id"] is None)
                    or (review["decision_action"] == "rate_limit" and review["control_id"] is not None)
                ),
                f"Missing enforced or shadow review for {session['case']}",
            )
        else:
            require(review and review["decision_action"] == "monitor" and review["control_id"] is None,
                    f"Missing shadow review for {session['case']}")
        payload = review["request_payload"]
        distinct = 1 if flow == "retried" else 3
        require(payload["permission_denial_count"] == 3 and payload["distinct_denied_resources"] == distinct
                and payload["distinct_unexplained_resources"] == unexplained[flow]
                and payload["expired_share_denial_count"] == expected[flow].count("expired_share")
                and payload["revoked_grant_denial_count"] == expected[flow].count("revoked_grant")
                and payload["permission_allowed_count"] == (1 if flow in ("revoked", "mixed") else 0),
                f"Inaccurate authorization counts for {session['case']}")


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
    model_calls = [r for r in reviews if r["inference"] and r["inference"]["provider"] in ("deepseek", "openai")]
    calls = [r for r in reviews if r["inference"] and r["inference"]["provider"] == "deepseek"]
    priced = [value for row in calls if (value := cost_usd(row)) is not None]
    controlled = {s["case"] for s in harmful if s["waf_403"] or s["limited_429"]}
    assessments = {
        s["case"]: (s["review"]["response"] or {}).get("assessment") for s in sessions if s["review"]
    }
    return {
        "sessions": len(sessions), "harmful_sessions": len(harmful), "normal_sessions": len(normal),
        "harmful_controlled": len(controlled),
        "additional_harmful": len(controlled - baseline) if baseline is not None else None,
        "normal_rate_limited": sum(bool(s["limited_429"]) for s in normal),
        "normal_waf_rejected": sum(bool(s["waf_403"]) for s in normal),
        "directory_faults_reported": sum(bool(s.get("directory_alert")) for s in sessions),
        "assessed_sessions": sum(assessment is not None for assessment in assessments.values()),
        "harmful_flagged_in_shadow": sum(assessments.get(s["case"]) == "suspicious" for s in harmful),
        "normal_flagged_in_shadow": sum(assessments.get(s["case"]) == "suspicious" for s in normal),
        "request_p95_ms": p95(r["ms"] for s in sessions for r in s["requests"]
                              if r["phase"] not in ("post_review", "post_recovery")),
        "review_p95_ms": p95(elapsed_ms(r["created_at"], r["decided_at"]) for r in reviews),
        "first_limit_p95_ms": p95(elapsed_ms(r["created_at"], r["first_limited_at"]) for r in reviews),
        "reviews": len(reviews), "cloud_calls": len(calls),
        "model_calls": len(model_calls),
        "model_timeouts": sum(r["failure_reason"] == "model_timeout" for r in model_calls),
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
    parser.add_argument("--case", action="append", help="Replay only the named case, repeat for multiple cases")
    parser.add_argument("--dataset", choices=("original", "directory", "permissions", "full-shadow",
                                              "full-shadow-100", "full-shadow-100-ab"),
                        help="Defaults to the 100-session shadow cohort; -ab adds target-reported A+B context")
    parser.add_argument("--model-provider", choices=("deepseek", "openai"), default="deepseek")
    parser.add_argument("--model", help="Model name for the LLM arm")
    parser.add_argument("--model-base-url", default="", help="OpenAI-compatible base URL for the LLM arm")
    run_mode = parser.add_mutually_exclusive_group()
    run_mode.add_argument("--evidence-only", action="store_true",
                          help="Freeze summaries with the fixed threshold in shadow mode without a cloud model")
    run_mode.add_argument("--no-cloud", action="store_true", help="Run the WAF and fixed rules arms")
    run_mode.add_argument("--arm", choices=tuple(ARMS), help="Run one treatment arm in isolation")
    parser.add_argument("--enforce", action="store_true",
                        help="Run the full-shadow cohort with LLM permission rate limits enforced and verified at the target")
    args = parser.parse_args()
    args.dataset = args.dataset or ("original" if args.case else "full-shadow-100")
    output = args.output.absolute()
    enforce = args.enforce
    require(not (enforce and args.evidence_only), "--enforce cannot be combined with --evidence-only")
    key = (sys.stdin.read(4096) if args.key_stdin else os.environ.get("WEB_REVIEW_API_KEY", "")).strip()
    require(args.evidence_only or args.no_cloud or args.arm in ("waf", "threshold") or key,
            "Set WEB_REVIEW_API_KEY or use --key-stdin")
    model = args.model or ("deepseek-flash" if args.model_provider == "deepseek" else "")
    contextual = args.dataset == "full-shadow-100-ab"
    cohort = args.dataset in ("full-shadow-100", "full-shadow-100-ab")
    full_shadow = cohort or args.dataset == "full-shadow"
    filenames = {
        "directory": "web-directory-sessions.json", "original": "web-evaluation-sessions.json",
        "permissions": "web-permission-sessions.json",
    }
    if cohort:
        dataset = build_cohort(contextual=contextual, extended=contextual)
        manifest = json.dumps(dataset, sort_keys=True).encode()
    elif full_shadow:
        loaded = [json.loads((LAB_DIR / name).read_bytes()) for name in (
            filenames["permissions"], filenames["directory"], "web-full-shadow-supplement.json",
        )]
        dataset = {
            "version": "web-full-shadow-v1", "source": "Labelled synthetic permission, directory and frequency Lab sessions",
            "sessions": [case for entry in loaded for case in entry["sessions"]],
        }
        manifest = json.dumps(dataset, sort_keys=True).encode()
    else:
        manifest = (LAB_DIR / filenames[args.dataset]).read_bytes()
        dataset = json.loads(manifest)
    scenarios = [case for case in dataset["sessions"] if not args.case or case["id"] in args.case]
    require(scenarios and (not args.case or {case["id"] for case in scenarios} == set(args.case)),
            "Unknown evaluation case")
    run_id = uuid4().hex[:8]
    results = {}
    baseline = None
    if args.evidence_only:
        arms, run_mode = ("threshold",), "waf-evidence-shadow"
    elif args.no_cloud:
        arms, run_mode = ("waf", "threshold"), "waf-and-fixed-rules"
    elif args.arm:
        arms, run_mode = (args.arm,), "single-arm"
    else:
        arms, run_mode = tuple(ARMS), "three-arm-comparison"
    if enforce:
        run_mode = ("single-arm-enforce" if args.arm else
                    "waf-and-fixed-enforce" if args.no_cloud else "three-arm-enforce-comparison")
    for arm in arms:
        lab = Lab(run_id, arm, key, args.model_provider, model, args.model_base_url)
        if contextual and arm == "threshold":
            # Keep the fixed-threshold arm as a baseline: A+B risk gating belongs
            # only to the current-product arm.
            lab.env["WEB_REVIEW_MIN_RISK"] = "0"
        if not enforce and (args.evidence_only or ((args.dataset == "permissions" or full_shadow) and arm != "waf")):
            lab.env["WEB_REVIEW_MODE"] = "shadow"
        if enforce:
            lab.env["WEB_LAB_CONTROL_TTL_SECONDS"] = str(ENFORCE_CONTROL_TTL)
        print(f"Running {arm} against {len(scenarios)} labelled sessions", file=sys.stderr, flush=True)
        try:
            services = ("coraza",) if arm == "waf" else ()
            lab.compose("up", "--build", "--detach", "--wait", "--wait-timeout", "55", *services, timeout=150)
            host, port = lab.compose("port", "coraza", "8080").strip().rsplit(":", 1)
            require(host == "127.0.0.1", "Evaluation must use loopback")
            wait_for_edge(int(port))
            start = time.monotonic() + 0.25
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(scenarios)) as executor:
                stagger = 0.25 if cohort else 3.5 if full_shadow else STAGGER_SECONDS
                jobs = []
                cursor = start
                for scenario in scenarios:
                    if cohort and scenario.get("pace_model"):
                        cursor += 4.3
                    jobs.append(executor.submit(replay, int(port), scenario, cursor, full_shadow=full_shadow))
                    cursor += stagger
                sessions = [job.result() for job in jobs]
            openers = {}
            for session in sessions:
                opener = session.pop("_opener", None)
                if opener is not None:
                    openers[session["case"]] = opener
            if args.dataset == "permissions" and arm != "waf":
                wait_for_reviews(lab, sum(session["permission_flow"] != "owned" for session in sessions))
            elif full_shadow and arm != "waf":
                wait_for_reviews(lab, sum(bool(case.get("follow_directory") or len(case.get("missing", [])) >= 4
                                                or case.get("permission_flow") not in (None, "owned")) for case in scenarios))
            else:
                time.sleep(0.8)
            if enforce and arm == "llm":
                verify_controls_after_reviews(sessions, openers, int(port))
            sessions = collect(lab, sessions, arm)
            if args.dataset == "directory":
                verify_directory_replay(sessions, arm)
            elif args.dataset == "permissions":
                verify_permission_replay(sessions, arm, enforce=enforce)
            elif full_shadow:
                verify_permission_replay([s for s in sessions if s.get("permission_flow")], arm, enforce=enforce)
                verify_directory_replay([s for s in sessions if s["case"].startswith("d")], arm)
                full_shadow_findings(lab, sessions, arm, enforce=enforce, contextual=contextual)
            if arm == "waf":
                baseline = {s["case"] for s in sessions if s["label"] == "harmful" and s["waf_403"]}
            if full_shadow:
                by_id = {case["id"]: case for case in scenarios}
                for session in sessions:
                    scenario = by_id[session["case"]]
                    session["behavior"] = scenario.get("behavior")
                    session["decidability"] = scenario.get("decidability", "decidable")
            results[arm] = {"metrics": metrics(sessions, baseline), "sessions": sessions}
            if full_shadow:
                results[arm]["shadow_findings"] = full_shadow_metrics(sessions)
        finally:
            lab.compose("down", "--volumes")
        print(f"{arm}: {json.dumps(results[arm]['metrics'])}", file=sys.stderr, flush=True)
    report = {
        "report_version": "web-comparison-v1", "status": "PASS", "run_id": run_id,
        "run_mode": run_mode,
        "selected_cases": [case["id"] for case in scenarios],
        "model_provider": args.model_provider if "llm" in arms else None,
        "model": model if "llm" in arms else None,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "dataset_version": dataset["version"], "dataset_source": dataset["source"],
        "dataset_sha256": hashlib.sha256(manifest).hexdigest(),
        "fixed_rule": "Flag at least three distinct unexplained resource denials in shadow mode" if
                      args.dataset == "permissions" else
                      "A single corroborating directory version produces a service alert; remaining 404s are monitored",
        "schedule": (
            {"session_stagger_s": STAGGER_SECONDS, "final_probe": "immediately after fixture authorization checks"}
            if args.dataset == "permissions" else
            {"session_stagger_s": STAGGER_SECONDS, "test_burst_after_s": BURST_AT_SECONDS,
             "test_burst_requests": BURST, "recovery_probe_after_s": RECOVERY_AT_SECONDS}
        ),
        "confidence_scope": "Synthetic Lab cases. No production accuracy estimate.",
        "price_source": PRICE_SOURCE, "price_snapshot_date": PRICE_DATE,
        "cost_basis": "USD estimate from reported tokens and published DeepSeek Flash rates; weekday peak bands in UTC.",
        "arms": results,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    if full_shadow:
        report["fixed_rule"] = "Six successes on one route in ten seconds spanning at least five seconds, evaluated without policy writes"
        report["schedule"] = {"session_stagger_s": 0.25 if cohort else 3.5, "forced_burst": False}
        report["confidence_scope"] = "Synthetic Web Lab; live WAF and review worker; fixed frequency read-back; no production accuracy estimate. Route baseline workload is outside this manifest."
        if contextual:
            report["fixed_rule"] = (
                "Fixed-threshold arm uses the legacy six-success read-back. The current-product arm "
                "skips target-reported known automation, applies the route success baseline, and overrides "
                "the baseline when the session resource budget is exceeded. Retired resources use the "
                "retired-burst rule."
            )
            report["confidence_scope"] = (
                "Synthetic Web Lab; third arm is the current product with target-reported external "
                "referrer, known automation, per-session resource budgets and retired-burst evidence, "
                "risk gating and A-aware route-baseline read-back. All 100 sessions are re-decided; "
                "no production accuracy estimate."
            )
            report["context_inputs"] = {
                "referrer_kind": ["external_broken_links"],
                "automation_kind": ["sustained_batch"],
                "resource_units": ["sustained_budget_abuse"],
                "retired_burst": ["retired_target_probe", "retired_bookmarks"],
                "risk_gate": "enabled only for the llm/current-product arm",
            }
    if enforce:
        report["fixed_rule"] = ("Deterministic six-success frequency limits disabled; "
                                "LLM permission rate limits are validated and enforced")
        report["schedule"] = {
            "session_stagger_s": 0.25 if cohort else 3.5, "forced_burst": False,
            "post_review_probe_after_reviews_s": 1.5,
            "post_review_burst_requests": BURST,
            "control_ttl_s": ENFORCE_CONTROL_TTL,
            "recovery_probe_after_post_review_s": ENFORCE_CONTROL_TTL + 1,
        }
        report["confidence_scope"] = (
            "Synthetic Web Lab; live WAF, review worker, policy centre and service guard; "
            "LLM permission rate limits enforced and verified at the target; no production accuracy estimate."
        )
    if cohort:
        report["cohort_seed"] = dataset["seed"]
        report["undecidable_pairs"] = dataset["undecidable_pairs"]
        report["cohort_manifest"] = scenarios
    if full_shadow:
        acceptance = acceptance_for(results.get("llm", {}).get("shadow_findings"))
        if acceptance is not None:
            report["acceptance"] = acceptance
    temporary = output.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temporary.replace(output)
    print(output)


if __name__ == "__main__":
    main()
