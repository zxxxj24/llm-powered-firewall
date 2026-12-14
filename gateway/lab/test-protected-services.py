"""Replay service faults and a legitimate sustained burst through the loopback Web Lab."""

import argparse
import json
import time
from http.cookiejar import CookieJar
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener
from uuid import uuid4

from web_lab_tools import compose, ingress_response_id, json_lines, waf_port


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class Client:
    def __init__(self, port, signed=True):
        self.port = port
        self.opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        if signed:
            require(self.request("/lab/session", method="POST")["status"] == 200, "Session setup failed")

    def request(self, route, method="GET"):
        supplied = str(uuid4())
        req = Request(
            f"http://127.0.0.1:{self.port}{route}", method=method,
            data=b"" if method == "POST" else None,
            headers={"Host": f"localhost:{self.port}", "X-Request-ID": supplied},
        )
        try:
            response = self.opener.open(req, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            response.read()
            return {"status": response.code, "request_id": ingress_response_id(response.headers, supplied)}


def api(path):
    return json.loads(compose(
        "exec", "-T", "policy-center", "python", "-c",
        "import sys, urllib.request; "
        "print(urllib.request.urlopen('http://127.0.0.1:8000/api/v1/' + sys.argv[1], timeout=2).read().decode())",
        path, review=True,
    ))


def wait_for(read, predicate):
    deadline = time.monotonic() + 14
    while time.monotonic() < deadline:
        result = read()
        if predicate(result):
            return result
        time.sleep(0.25)
    raise RuntimeError("Expected profile or review did not arrive before the cutoff")


def profiles():
    report = api("protected-services")
    require(not report["truncated"], "Profile exceeded its sample budget")
    return {route["route_group"]: route for route in report["routes"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=("threshold", "deepseek"), default="threshold")
    args = parser.parse_args()
    ready = compose("exec", "-T", "review-worker", "printenv", "WEB_REVIEW_PROVIDER", review=True).strip()
    require(ready == args.provider, f"Review worker provider is {ready}")
    port = waf_port(review=True)
    peers = [Client(port) for _ in range(3)]
    for peer in peers:
        for route in ("reports", "catalog"):
            require(peer.request(f"/lab/profile/{route}")["status"] == 200, "Healthy baseline failed")
    normal_burst = Client(port)
    anonymous = Client(port, signed=False)
    print("Authenticated baseline sampled. Waiting for it to leave the observation window.", flush=True)
    time.sleep(62)

    compose("exec", "-T", "rate-counters", "redis-cli", "SET",
            "web-lab:profile-reports-degraded", "1", "EX", "65", review=True)
    report_checks = [peer.request("/lab/profile/reports") for peer in peers]
    require(all(row["status"] == 503 for row in report_checks), "Fault did not reach real responses")
    profile = wait_for(profiles, lambda routes: routes.get("reports", {}).get("investigate_service_fault"))
    require(profile["reports"]["affected_previously_healthy_sessions"] == 3, "Wrong affected session count")
    wait_for(lambda: api("events?event_type=service_route_fault")["items"], bool)

    first = [normal_burst.request("/lab/profile/catalog") for _ in range(4)]
    time.sleep(32)
    second = [normal_burst.request("/lab/profile/catalog") for _ in range(4)]
    unauthenticated = anonymous.request("/lab/profile/catalog")
    require(all(row["status"] == 200 for row in [*first, *second, unauthenticated]),
            "Healthy catalog requests were interrupted")
    profile = wait_for(profiles, lambda routes: (
        routes.get("catalog", {}).get("deviating_sessions") == 1
        and routes["catalog"]["waf_complete_requests"] == 9
    ))
    require(profile["catalog"]["trusted_session_requests"] == 8, "Untrusted request was counted as a session")
    reviews = wait_for(
        lambda: [row for row in api("analysis/requests?contract_version=decision-v2")["items"]
                 if row["event_id"].startswith("web:route-deviation:")],
        lambda rows: len(rows) == 1 and rows[0]["status"] in ("completed", "failed", "skipped"),
    )
    detail = api(f"analysis/requests/{reviews[0]['analysis_id']}")
    require(detail["status"] == "completed" and detail["inference"]["provider"] == args.provider, detail)
    require(detail["control_id"] is None and detail["decision_action"] == "monitor", "Shadow policy escaped")
    require(detail["anchor_request_id"] in {row["request_id"] for row in second}, "Review tied to the wrong session")
    target = json_lines(compose("logs", "--no-color", "--no-log-prefix", "service-demo", review=True))
    handled = {line["request_id"]: line for line in target if line.get("event") == "profile_handled"}
    for result in [*report_checks, *first, *second, unauthenticated]:
        require(handled.get(result["request_id"], {}).get("status") == result["status"],
                "Target observation did not corroborate the ingress status")
    limited_ids = {line["request_id"] for line in target if line.get("event") == "rate_limited" and line.get("request_id")}
    normal_traffic = [[check] for check in report_checks] + [first + second]
    print(json.dumps({
        "status": "PASS", "provider": args.provider, "profile": profile,
        "normal_trusted_sessions": 4,
        "normal_sessions_with_rate_limit_recommendation": int(detail["response"]["action"] == "rate_limit"),
        "normal_sessions_with_verified_rate_limit": sum(
            any(row["status"] == 429 and row["request_id"] in limited_ids for row in traffic)
            for traffic in normal_traffic
        ),
        "review": detail,
    }, ensure_ascii=False, indent=2), flush=True)


if __name__ == "__main__":
    main()
