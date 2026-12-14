"""Exercise two signed sessions through the same local Coraza ingress."""

import json
import time
from datetime import datetime, timezone
from http.cookiejar import CookieJar
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener
from uuid import uuid4

from web_lab_tools import CADDY_ACCESS_COMMAND, compose, ingress_response_id, json_lines, waf_port


class Client:
    def __init__(self, port: int) -> None:
        self.port = port
        self.opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        session = Request(
            f"http://127.0.0.1:{port}/lab/session",
            method="POST",
            data=b"",
            headers={"Host": f"localhost:{port}", "User-Agent": "WebWafLab/1.0"},
        )
        with self.opener.open(session, timeout=5) as response:
            self.session_id = json.load(response)["session_id"]

    def probe(self, claimed_session: str | None = None) -> dict:
        request_id = str(uuid4())
        headers = {
            "Host": f"localhost:{self.port}", "User-Agent": "WebWafLab/1.0",
            "X-Request-ID": request_id,
        }
        if claimed_session:
            headers["X-Session-ID"] = claimed_session
        request = Request(f"http://127.0.0.1:{self.port}/probe", headers=headers)
        try:
            response = self.opener.open(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            request_id = ingress_response_id(response.headers, request_id)
            status = response.code
            if status == 200:
                require(json.load(response)["request_id"] == request_id, "Wrong response request ID")
            return {
                "request_id": request_id, "status": status, "retry_after": response.headers.get("Retry-After"),
            }


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def logs(service: str) -> list[dict]:
    return json_lines(compose("logs", "--no-color", "--no-log-prefix", service, rate_limit=True))


def wait_for_target_event(event: str, **expected: str) -> dict:
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        for record in logs("service-demo"):
            if record.get("event") == event and all(record.get(k) == v for k, v in expected.items()):
                return record
        time.sleep(0.15)
    raise RuntimeError(f"Target did not log {event} for {expected}")


def policy(action: str, control_id: str, *args: str) -> dict:
    return json.loads(compose(
        "exec", "-T", "policy-center", "python", "-m", "backend.policy.service_controls",
        action, control_id, *args, rate_limit=True,
    ))


def case_evidence(control_id: str) -> dict:
    return json.loads(compose(
        "exec", "-T", "policy-center", "python", "-c",
        "import sys, urllib.request; print(urllib.request.urlopen("
        "'http://127.0.0.1:8000/api/v1/web-evidence/controls/' + sys.argv[1], timeout=2).read().decode())",
        control_id, rate_limit=True,
    ))


def wait_for_case(control_id: str) -> dict:
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        evidence = case_evidence(control_id)
        if all(evidence[key]["state"] == "confirmed" for key in ("first_limit", "recovery")):
            return evidence
        time.sleep(0.2)
    raise RuntimeError(f"Application and ingress evidence did not agree: {evidence}")


def run_case(port: int, ending: str) -> dict:
    a, b = Client(port), Client(port)
    require(a.session_id != b.session_id, "The clients must have different signed sessions")
    initial = {"a": a.probe(), "b": b.probe()}
    trigger = [a.probe() for _ in range(4)]
    time.sleep(5.2)
    trigger.append(a.probe())
    require(all(item["status"] == 200 for item in [*initial.values(), *trigger]), "Initial probes failed")
    loaded = wait_for_target_event("control_loaded", session_id=a.session_id)
    control_id = loaded["control_id"]
    authorized = policy("show", control_id)
    require(
        authorized["state"] == "active" and authorized["loaded_at"] is not None
        and authorized["session_id"] == a.session_id and authorized["evidence_count"] == 6,
        "Policy centre did not approve and acknowledge the six-request session threshold",
    )

    burst = [a.probe() for _ in range(8)]
    blocked = [item for item in burst if item["status"] == 429]
    require(bool(blocked), "A did not receive HTTP 429")
    b_during = b.probe(claimed_session=a.session_id)
    require(b_during["status"] == 200, "B failed while A was rate limited")
    a_after_b = a.probe()
    require(a_after_b["status"] == 429, "A was no longer rate limited just after B's successful request")
    blocked.append(a_after_b)

    expires_at = datetime.fromisoformat(authorized["expires_at"].replace("Z", "+00:00"))
    if ending == "revoked":
        terminal = policy("revoke", control_id)
        require(terminal["state"] == ending, "Revocation was not recorded")
    else:
        time.sleep(max(0, (expires_at - datetime.now(timezone.utc)).total_seconds()))

    wait_for_target_event("control_removed", control_id=control_id)
    terminal = policy("show", control_id)
    require(terminal["state"] == ending, f"Unexpected final policy state {terminal['state']}")
    if ending == "revoked":
        require(datetime.now(timezone.utc) < expires_at, "Revocation check ran after natural expiry")

    started = time.monotonic()
    restored = [a.probe() for _ in range(5)]
    recovery_seconds = time.monotonic() - started
    require(
        all(item["status"] == 200 for item in restored) and recovery_seconds < 0.5,
        "A did not pass a full five-request burst inside one token refill interval",
    )
    before_peer = wait_for_case(control_id)
    require(before_peer["comparison"]["state"] == "unrecorded", "Comparison appeared without verification")
    policy("verify-peer", control_id, b_during["request_id"])
    chain = case_evidence(control_id)
    require(chain["comparison"]["state"] == "confirmed" and chain["comparison"]["request_id"] == b_during["request_id"],
            "Platform did not retain the verified B request")
    require(chain["first_limit"]["request_id"] in {row["request_id"] for row in blocked},
            "Platform first limit did not match real A traffic")
    require(chain["recovery"]["request_id"] in {row["request_id"] for row in restored},
            "Platform recovery did not match real A traffic")
    require(set(chain["approval"]["evidence_request_ids"]) == {row["request_id"] for row in [initial["a"], *trigger]},
            "Approval evidence did not retain the actual observations")

    edge = json_lines(compose(*CADDY_ACCESS_COMMAND, rate_limit=True))
    target = logs("service-demo")

    def match(probe: dict, session_id: str) -> dict:
        request_id = probe["request_id"]
        ingress = [
            record for record in edge
            if record.get("request_id") == request_id
        ]
        handled = [
            record for record in target
            if record.get("event") == "probe_handled" and record.get("request_id") == request_id
        ]
        require(len(ingress) == 1, f"Missing unique WAF access record for {request_id}")
        require(ingress[0]["status"] == probe["status"], f"WAF status mismatch for {request_id}")
        if probe["status"] == 429:
            denied = [
                record for record in target
                if record.get("event") == "rate_limited" and record.get("request_id") == request_id
            ]
            require(
                not handled and len(denied) == 1 and denied[0]["control_id"] == control_id
                and denied[0]["session_id"] == session_id and int(probe["retry_after"] or 0) > 0,
                f"429 lacked independent target evidence or Retry-After for {request_id}",
            )
        else:
            require(
                probe["status"] == 200 and len(handled) == 1 and handled[0]["session_id"] == session_id,
                f"Business handler log did not match the expected session for {request_id}",
            )
        return {
            **probe, "ingress_peer_ip": ingress[0]["request"]["remote_ip"], "handler_receipts": len(handled),
        }

    observed = {
        "initial_a": match(initial["a"], a.session_id),
        "initial_b": match(initial["b"], b.session_id),
        "a_limited": [match(item, a.session_id) for item in blocked],
        "b_during": match(b_during, b.session_id),
        "a_restored": [match(item, a.session_id) for item in restored],
    }
    shared_ip = observed["b_during"]["ingress_peer_ip"]
    require(
        all(
            result["ingress_peer_ip"] == shared_ip
            for result in [observed["initial_a"], observed["initial_b"], *observed["a_limited"], *observed["a_restored"]]
        ),
        "The sessions did not share the same ingress peer IP",
    )
    return {
        "case": ending, "a_session_id": a.session_id, "b_session_id": b.session_id,
        "shared_ingress_ip": shared_ip, "authorization": authorized, "terminal_control": terminal,
        "recovery_seconds": round(recovery_seconds, 3), "platform_evidence": chain, **observed,
    }


def main() -> None:
    port = waf_port(rate_limit=True)
    cases = [run_case(port, ending) for ending in ("revoked", "expired")]
    print(json.dumps({"result": "PASS", "cases": cases}, indent=2))


if __name__ == "__main__":
    main()
