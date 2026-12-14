"""Exercise Web review against the actual Coraza, service and policy centre."""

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
    def __init__(self, port, trusted=True):
        self.port = port
        self.opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        if trusted:
            status, _, _ = self.request("/lab/session", method="POST")
            require(status == 200, "Lab session could not be created")

    def request(self, path="/probe", method="GET"):
        request_id = str(uuid4())
        request = Request(
            f"http://127.0.0.1:{self.port}{path}", method=method,
            data=b"" if method == "POST" else None,
            headers={"Host": f"localhost:{self.port}", "User-Agent": "WebReviewLab/1.0",
                     "X-Request-ID": request_id},
        )
        try:
            response = self.opener.open(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            return response.code, ingress_response_id(response.headers, request_id), response.headers.get("Retry-After")


def api(path):
    return json.loads(compose(
        "exec", "-T", "policy-center", "python", "-c",
        "import sys,urllib.request; "
        "print(urllib.request.urlopen('http://127.0.0.1:8000/api/v1/' + sys.argv[1], timeout=2)"
        ".read().decode())",
        path, review=True,
    ))


def reviews():
    return api("analysis/requests?limit=25")["items"]


def service_logs():
    return json_lines(compose("logs", "--no-color", "--no-log-prefix", "service-demo", review=True))


def wait_for(get, check):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        value = get()
        if check(value):
            return value
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for review state. Last result: {value}")


def candidate(port, names, *, trusted=True, pending_check=False):
    existing = {row["analysis_id"] for row in reviews()}
    a = Client(port, trusted=trusted)
    signals = [a.request(f"/lab/resource/{name}") for name in names]
    require(all(status == 404 for status, _, _ in signals), "Lab signal did not reach the 404 handler")
    new = wait_for(
        lambda: [row for row in reviews() if row["analysis_id"] not in existing],
        bool,
    )
    require(len(new) == 1, "Expected exactly one review per signal")
    job = new[0]
    pending = None
    if pending_check:
        require(job["status"] in ("queued", "processing"), "Stub already returned before the pending check")
        status, request_id, _ = a.request()
        require(status == 200, "The request during review was interrupted")
        pending = {"observed_job_state": job["status"], "status": status, "request_id": request_id}
    detail_path = f"analysis/requests/{job['analysis_id']}"
    detail = wait_for(lambda: api(detail_path), lambda row: row["status"] in ("completed", "failed", "skipped"))
    require(detail["anchor_request_id"] in {request_id for _, request_id, _ in signals}, "Wrong alert anchor")
    event = api(f"events/{job['event_id']}")
    require(event["analysis_status"] == detail["status"], "Alert and review status did not agree")
    return a, detail, pending, detail_path


def enforce(port):
    client, detail, pending, _ = candidate(port, ("one", "two", "three", "one"), pending_check=True)
    require(detail["model"] == "web-review-stub" and detail["response"]["assessment"] == "inconclusive", detail)
    require(detail["decision_action"] == "monitor" and detail["failure_reason"] is None, detail)
    require(detail["control_id"] is None and detail["actual_action"] == "unchanged", detail)
    status, subsequent_id, _ = client.request()
    require(status == 200, "The unsupported recommendation altered forwarding")
    handled = {row.get("request_id") for row in service_logs() if row.get("event") == "probe_handled"}
    require({pending["request_id"], subsequent_id} <= handled, "Missing business handler evidence")
    return {**detail, "during_review": pending, "subsequent_status": status, "subsequent_request_id": subsequent_id}


def no_control(port, scenario):
    names = {
        "insufficient_evidence": ("one",) * 4,
        "untrusted_session": ("one",),
        "model_timeout": ("one", "two", "three", "one"),
        "real": ("one", "two", "three", "one"),
    }
    client, detail, _, _ = candidate(port, names[scenario], trusted=scenario != "untrusted_session")
    if scenario == "real":
        require(detail["status"] == "completed" and detail["model"] not in (None, "web-review-stub"), detail)
    else:
        require(detail["failure_reason"] == scenario, detail)
    require(detail["control_id"] is None and detail["actual_action"] == "unchanged", detail)
    status, request_id, _ = client.request()
    require(status == 200, "Existing forwarding changed without an authorized control")
    return {**detail, "subsequent_status": status, "subsequent_request_id": request_id}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=("stub", "timeout", "real"))
    suite = parser.parse_args().suite
    port = waf_port(review=True)
    if suite == "stub":
        result = {"enforce": enforce(port)}
        for scenario in ("insufficient_evidence", "untrusted_session"):
            result[scenario] = no_control(port, scenario)
    else:
        result = no_control(port, "model_timeout" if suite == "timeout" else "real")
    print(json.dumps({"result": "PASS", "suite": suite, "evidence": result}, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
