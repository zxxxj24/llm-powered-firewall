"""Send two local HTTP requests and correlate the Coraza and target logs."""

import argparse
import json
import re
import time
from http.client import HTTPConnection
from uuid import uuid4

from web_lab_tools import CADDY_ACCESS_COMMAND, compose, ingress_response_id, json_lines, request_ids, waf_port

SCANNER_RULE = "913100"


def probe(port: int, request_id: str, user_agent: str) -> tuple[int, str, str | None]:
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(
            "GET",
            "/probe",
            headers={"Host": f"localhost:{port}", "X-Request-ID": request_id, "User-Agent": user_agent},
        )
        response = connection.getresponse()
        body = response.read()
        return (
            response.status, ingress_response_id(response.headers, request_id),
            json.loads(body).get("request_id") if response.status == 200 else None,
        )
    finally:
        connection.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    lab = parser.add_mutually_exclusive_group()
    lab.add_argument("--with-rate-limit", action="store_true")
    lab.add_argument("--with-review", action="store_true")
    options = parser.parse_args()
    port = waf_port(rate_limit=options.with_rate_limit, review=options.with_review)

    supplied_id = str(uuid4())
    allowed_status, allowed_id, response_id = probe(port, supplied_id, "WebWafLab/1.0")
    # The User-Agent is a static CRS match. Both requests use the same harmless route.
    blocked_status, blocked_id, _ = probe(port, supplied_id, "Nikto")

    def logs(*args: str) -> list[dict]:
        return json_lines(compose(*args, rate_limit=options.with_rate_limit, review=options.with_review))

    edge = logs(*CADDY_ACCESS_COMMAND)
    diagnostics = logs("logs", "--no-color", "--no-log-prefix", "coraza")
    target = logs("logs", "--no-color", "--no-log-prefix", "service-demo")
    audit = logs("exec", "-T", "coraza", "cat", "/var/log/coraza/audit.log")

    def observed(request_id: str, status: int) -> dict:
        return {
            "request_id": request_id,
            "http_status": status,
            "edge_statuses": [
                record["status"]
                for record in edge
                if record.get("request_id") == request_id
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
        for record in diagnostics
        if record.get("logger") == "http.handlers.waf"
        and marker is not None
        and marker in record["msg"]
    )
    rule_ids = sorted(set(re.findall(r'\[id "(\d+)"\]', waf_messages)))
    passed = (
        allowed_status == 200
        and allowed_id != blocked_id
        and response_id == allowed_id
        and allowed["edge_statuses"] == [200]
        and allowed["target_receipts"] == 1
        and blocked_status == 403
        and blocked["edge_statuses"] == [403]
        and blocked["target_receipts"] == 0
        and len(interrupted) == 1
        and SCANNER_RULE in rule_ids
    )
    persisted = None
    if passed and (options.with_rate_limit or options.with_review):
        # IDs come from the local ingress response and have already been validated as UUIDs.
        sql = f"""
            SELECT json_build_object(
                'transactions', (
                    SELECT json_object_agg(request_id, to_jsonb(w) - 'observed_at' - 'ingested_at')
                    FROM web_waf_transactions w
                    WHERE service_id = 'web-lab' AND request_id IN ('{allowed_id}', '{blocked_id}')
                ),
                'alerts', (
                    SELECT json_agg(json_build_object(
                        'native_id', coraza_transaction_id, 'scope', normalized_data->>'scope',
                        'verdict', verdict, 'analysis_status', analysis_status
                    ))
                    FROM security_events
                    WHERE normalized_data->>'service_id' = 'web-lab'
                      AND normalized_data->>'request_id' = '{blocked_id}'
                ),
                'app_observations', (
                    SELECT count(*) FROM service_observations
                    WHERE service_id = 'web-lab' AND request_id = '{blocked_id}'
                )
            )
        """
        deadline = time.monotonic() + 5
        while True:
            persisted = json.loads(compose(
                "exec", "-T", "policy-db", "psql", "-U", "test", "-d", "web_lab", "-At", "-c", sql,
                rate_limit=options.with_rate_limit, review=options.with_review,
            ))
            if persisted["alerts"] or time.monotonic() >= deadline:
                break
            time.sleep(0.15)
        transactions = persisted["transactions"] or {}
        clean = transactions.get(allowed_id, {})
        rejected = transactions.get(blocked_id, {})
        passed = (
            clean.get("complete") and clean["rule_ids"] == [] and not clean["interrupted"]
            and rejected.get("complete") and rejected["interrupted"]
            and str(rejected["coraza_transaction_id"]) == interrupted[0]
            and int(SCANNER_RULE) in rejected["rule_ids"]
            and persisted["alerts"] == [{
                "native_id": interrupted[0], "scope": "service",
                "verdict": "rejected", "analysis_status": "not_required",
            }]
            and persisted["app_observations"] == 0
        )
    print(json.dumps({
        "result": "PASS" if passed else "FAIL",
        "client_request_id_overridden": supplied_id not in (allowed_id, blocked_id),
        "allowed": {**allowed, "response_request_id": response_id},
        "blocked": {**blocked, "coraza_transaction_ids": interrupted, "crs_rule_ids": rule_ids},
        "database_evidence": persisted,
    }, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
