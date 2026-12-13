"""Send two local HTTP requests and correlate the Coraza and target logs."""

import argparse
import json
import re
from http.client import HTTPConnection
from uuid import uuid4

from web_lab_tools import compose, json_lines, request_ids, waf_port

SCANNER_RULE = "913100"


def probe(port: int, request_id: str, user_agent: str) -> tuple[int, str | None]:
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(
            "GET",
            "/probe",
            headers={"Host": f"localhost:{port}", "X-Request-ID": request_id, "User-Agent": user_agent},
        )
        response = connection.getresponse()
        body = response.read()
        return response.status, json.loads(body).get("request_id") if response.status == 200 else None
    finally:
        connection.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    lab = parser.add_mutually_exclusive_group()
    lab.add_argument("--with-rate-limit", action="store_true")
    lab.add_argument("--with-review", action="store_true")
    options = parser.parse_args()
    port = waf_port(rate_limit=options.with_rate_limit, review=options.with_review)

    allowed_id, blocked_id = str(uuid4()), str(uuid4())
    allowed_status, response_id = probe(port, allowed_id, "WebWafLab/1.0")
    # The User-Agent is a static CRS match. Both requests use the same harmless route.
    blocked_status, _ = probe(port, blocked_id, "Nikto")

    def logs(*args: str) -> list[dict]:
        return json_lines(compose(*args, rate_limit=options.with_rate_limit, review=options.with_review))

    edge = logs("logs", "--no-color", "--no-log-prefix", "coraza")
    target = logs("logs", "--no-color", "--no-log-prefix", "service-demo")
    audit = logs("exec", "-T", "coraza", "cat", "/var/log/coraza/audit.log")

    def observed(request_id: str, status: int) -> dict:
        return {
            "request_id": request_id,
            "http_status": status,
            "edge_statuses": [
                record["status"]
                for record in edge
                if request_id in request_ids(record.get("request", {}).get("headers", {}))
            ],
            "target_receipts": sum(
                record.get("event") == "probe_received" and record.get("request_id") == request_id
                for record in target
            ),
        }

    allowed = observed(allowed_id, allowed_status)
    blocked = observed(blocked_id, blocked_status)
    interrupted = [
        tx["id"]
        for record in audit
        if (tx := record["transaction"])["is_interrupted"]
        and blocked_id in request_ids(tx["request"]["headers"])
    ]
    marker = f'[unique_id "{interrupted[0]}"]' if len(interrupted) == 1 else None
    waf_messages = "\n".join(
        record["msg"]
        for record in edge
        if record.get("logger") == "http.handlers.waf"
        and marker is not None
        and marker in record["msg"]
    )
    rule_ids = sorted(set(re.findall(r'\[id "(\d+)"\]', waf_messages)))
    passed = (
        allowed_status == 200
        and response_id == allowed_id
        and allowed["edge_statuses"] == [200]
        and allowed["target_receipts"] == 1
        and blocked_status == 403
        and blocked["edge_statuses"] == [403]
        and blocked["target_receipts"] == 0
        and len(interrupted) == 1
        and SCANNER_RULE in rule_ids
    )
    print(json.dumps({
        "result": "PASS" if passed else "FAIL",
        "allowed": {**allowed, "response_request_id": response_id},
        "blocked": {**blocked, "coraza_transaction_ids": interrupted, "crs_rule_ids": rule_ids},
    }, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
