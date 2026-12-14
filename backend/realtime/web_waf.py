"""Ingest the private Web Lab Coraza JSON audit stream outside HTTP forwarding."""

import json
import logging
import math
import re
import time
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from functools import partial
from hashlib import sha256
from pathlib import Path
from uuid import UUID

from sqlalchemy import bindparam, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.db.session import SessionLocal
from backend.detection.adapters import coraza_attack_type
from backend.models.security_event import SecurityEvent
from backend.models.web_waf import WebIngressReceipt, WebWafTransaction
from backend.policy.confidence import classify_coraza
from backend.realtime.tailer import TailState, read_new_lines
from backend.schemas.web_evidence import OperatorHttpAudit

LOGGER = logging.getLogger(__name__)
RULE_ID = re.compile(r'\[id "([1-9][0-9]{0,8})"\]')
NATIVE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
LAB_PATH = re.compile(r"/(?:probe|lab/(?:directory|resource/[A-Za-z0-9_-]{1,40}|"
                      r"permissions/items/[A-Za-z0-9_-]{1,40}|profile/(?:catalog|reports)))")
HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
HTTP_PROTOCOLS = {"HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3", "HTTP/3.0"}
OPERATOR_AUDIT_SEARCH_BYTES = 4 * 1024 * 1024
OPERATOR_HEADERS = {
    "accept-encoding": re.compile(r"(?:gzip|identity|deflate|br|zstd)(?:, ?(?:gzip|identity|deflate|br|zstd))*"),
    "connection": re.compile(r"close|keep-alive", re.IGNORECASE),
    "content-length": re.compile(r"[0-9]{1,10}"),
    "content-type": re.compile(r"application/json|application/x-www-form-urlencoded|text/plain"),
}


@dataclass(frozen=True)
class AuditTransaction:
    coraza_transaction_id: str
    request_id: UUID | None
    observed_at: datetime
    interrupted: bool
    complete: bool
    rule_ids: list[int]
    request_method: str | None = None
    request_path: str | None = None
    request_excerpt: dict | None = None


def ingress_request_id(headers: object) -> UUID | None:
    if not isinstance(headers, dict):
        return None
    values = [value for key, value in headers.items() if key.lower() == "x-request-id"]
    if len(values) != 1 or not isinstance(values[0], list) or len(values[0]) != 1:
        return None
    raw = values[0][0]
    if not isinstance(raw, str):
        return None
    try:
        request_id = UUID(raw)
    except ValueError:
        return None
    return request_id if request_id.version == 4 and str(request_id) == raw else None


def byte_count(value: object) -> int | None:
    return value if type(value) is int and 0 <= value < 2**31 else None


def operator_request_excerpt(request: dict, request_id: UUID, *, query_omitted: bool) -> dict:
    headers = {"x-request-id": [str(request_id)]}
    for name, values in request["headers"].items():
        normalized = name.lower()
        pattern = OPERATOR_HEADERS.get(normalized)
        if pattern and isinstance(values, list) and 0 < len(values) <= 3 and all(
            isinstance(value, str) and len(value) <= 80 and pattern.fullmatch(value) for value in values
        ):
            headers[normalized] = values
    protocol = request.get("protocol")
    return {
        "protocol": protocol if isinstance(protocol, str) and protocol in HTTP_PROTOCOLS else None,
        "headers": headers, "body_bytes": byte_count(request.get("length")), "query_omitted": query_omitted,
    }


def read_operator_http_audit(
    path: str, request_id: UUID, native_id: str, observed_at: datetime,
) -> OperatorHttpAudit | None:
    """Read one bound transaction from the retained lab archive without creating another copy."""
    try:
        with Path(path).open("rb") as handle:
            end = handle.seek(0, 2)
            start = max(0, end - OPERATOR_AUDIT_SEARCH_BYTES)
            handle.seek(start)
            data = handle.read(end - start)
    except OSError:
        return None
    if start:
        data = data.partition(b"\n")[2]
    native_key = native_id.encode("ascii")
    request_key = str(request_id).encode("ascii")
    for line in reversed(data.split(b"\n")):
        if native_key not in line or request_key not in line:
            continue
        try:
            record = json.loads(line)
            tx = record["transaction"]
            request = tx["request"]
            stamp = datetime.fromtimestamp(tx["unix_timestamp"] / 1_000_000_000, timezone.utc)
            if tx["id"] != native_id or stamp != observed_at or ingress_request_id(request.get("headers")) != request_id:
                continue
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, OSError):
            continue
        response = tx.get("response")
        messages = record.get("messages")
        return OperatorHttpAudit(
            request=request, response=response if isinstance(response, dict) and response else None,
            connection={key: tx[key] for key in ("client_ip", "client_port", "host_ip", "host_port") if key in tx},
            rule_messages=[message["error_message"][:1200] for message in messages[:16]
                           if isinstance(message, dict) and isinstance(message.get("error_message"), str)]
            if isinstance(messages, list) else [],
        )
    return None


def parse_audit(line: str, *, retain_lab_target: bool = False) -> AuditTransaction:
    record = json.loads(line)
    tx = record["transaction"]
    native_id = tx["id"]
    timestamp = tx["unix_timestamp"]
    interrupted = tx["is_interrupted"]
    if not (
        isinstance(native_id, str) and NATIVE_ID.fullmatch(native_id)
        and type(timestamp) is int and timestamp > 0 and type(interrupted) is bool
    ):
        raise ValueError("Invalid Coraza transaction metadata")
    observed_at = datetime.fromtimestamp(timestamp / 1_000_000_000, timezone.utc)
    request = tx.get("request")
    headers = request.get("headers") if isinstance(request, dict) else None
    request_id = ingress_request_id(headers)
    method = path = excerpt = None
    if retain_lab_target and request_id is not None:
        raw_method, uri = request.get("method"), request.get("uri")
        candidate = uri.partition("?")[0] if isinstance(uri, str) else ""
        if isinstance(raw_method, str) and raw_method in HTTP_METHODS and LAB_PATH.fullmatch(candidate):
            method, path = raw_method, candidate
            excerpt = operator_request_excerpt(request, request_id, query_omitted="?" in uri)
    producer = tx.get("producer")
    # The pinned ABHZ audit stream omits messages when the completed list is empty.
    complete = isinstance(producer, dict) and producer.get("rule_engine") == "On" and bool(producer.get("stopwatch"))
    messages = record.get("messages", [])
    rule_ids = set()
    if not isinstance(messages, list):
        complete = False
        messages = []
    for message in messages:
        error = message.get("error_message") if isinstance(message, dict) else None
        match = RULE_ID.search(error) if isinstance(error, str) else None
        if match is None:
            complete = False
        else:
            rule_ids.add(int(match.group(1)))
    if interrupted and not rule_ids:
        complete = False
    return AuditTransaction(
        native_id, request_id, observed_at, interrupted, complete, sorted(rule_ids), method, path, excerpt,
    )


def parse_ingress(line: str) -> dict | None:
    entry = json.loads(line)
    if not isinstance(entry.get("logger"), str) or not entry["logger"].startswith("http.log.access."):
        return None
    request_id = ingress_request_id({"x-request-id": [entry.get("request_id")]})
    status, timestamp = entry.get("status"), entry.get("ts")
    if request_id is None or type(status) is not int or not 100 <= status <= 599:
        return None
    if type(timestamp) not in (float, int) or not math.isfinite(timestamp) or timestamp <= 0:
        raise ValueError("Invalid ingress timestamp")
    return {
        "request_id": request_id, "status_code": status,
        "returned_at": datetime.fromtimestamp(timestamp, timezone.utc),
        "response_bytes": byte_count(entry.get("size")),
    }


def store_ingress(db: Session, service_id: str, batch: list[dict]) -> None:
    if not batch:
        return
    receipts = {}
    for record in batch:
        receipts.setdefault(record["request_id"], {"service_id": service_id, "response_bytes": None, **record})
    with db.begin():
        statement = insert(WebIngressReceipt).values(list(receipts.values()))
        db.execute(statement.on_conflict_do_update(
            index_elements=[WebIngressReceipt.service_id, WebIngressReceipt.request_id],
            set_={"response_bytes": statement.excluded.response_bytes},
            where=(WebIngressReceipt.response_bytes.is_(None) & statement.excluded.response_bytes.is_not(None)
                   & (WebIngressReceipt.status_code == statement.excluded.status_code)
                   & (WebIngressReceipt.returned_at == statement.excluded.returned_at)),
        ))


def store_batch(db: Session, service_id: str, transactions: list[AuditTransaction]) -> None:
    if not transactions:
        return
    with db.begin():
        inserted = db.execute(
            insert(WebWafTransaction)
            .values([{"service_id": service_id, **asdict(tx)} for tx in transactions])
            .on_conflict_do_nothing()
            .returning(
                WebWafTransaction.coraza_transaction_id, WebWafTransaction.request_id,
                WebWafTransaction.observed_at, WebWafTransaction.interrupted,
                WebWafTransaction.complete, WebWafTransaction.rule_ids,
            )
        )
        inserted_rows = inserted.all()
        inserted_ids = {row.coraza_transaction_id for row in inserted_rows}
        targets = [dict(native_id=tx.coraza_transaction_id, ingress_id=tx.request_id, audit_time=tx.observed_at,
                        method=tx.request_method, path=tx.request_path, excerpt=tx.request_excerpt)
                   for tx in transactions if tx.request_excerpt and tx.coraza_transaction_id not in inserted_ids]
        if targets:
            # Replay the retained source into old rows without changing their original audit or event.
            table = WebWafTransaction.__table__
            db.connection().execute(update(table).where(
                table.c.service_id == service_id,
                table.c.coraza_transaction_id == bindparam("native_id"),
                table.c.request_id == bindparam("ingress_id"),
                table.c.observed_at == bindparam("audit_time"),
                table.c.request_excerpt.is_(None),
                table.c.request_path.is_(None) | (table.c.request_path == bindparam("path")),
            ).values(request_method=bindparam("method"), request_path=bindparam("path"),
                     request_excerpt=bindparam("excerpt", type_=table.c.request_excerpt.type)), targets)
        for tx in inserted_rows:
            if not tx.interrupted:
                continue
            confidence = classify_coraza([str(rule_id) for rule_id in tx.rule_ids], True).confidence
            identity = sha256(f"{service_id}:{tx.coraza_transaction_id}".encode()).hexdigest()
            db.add(SecurityEvent(
                event_id=f"web:waf-reject:{identity}", event_time=tx.observed_at,
                source="coraza", collector="web_waf", event_type="waf_rejection",
                protocol="HTTP", severity=5, label="attack" if tx.rule_ids else "unknown",
                attack_type=coraza_attack_type([str(rule_id) for rule_id in tx.rule_ids]),
                action="reject", verdict="rejected", confidence=confidence, event_confidence=confidence,
                decision_route="record", analysis_status="not_required",
                coraza_transaction_id=tx.coraza_transaction_id,
                normalized_data={
                    "scope": "service", "service_id": service_id, "rule_ids": tx.rule_ids,
                    "request_id": str(tx.request_id) if tx.request_id is not None else None,
                    "audit_complete": tx.complete,
                },
            ))


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    settings = get_settings()
    parse_waf = partial(parse_audit, retain_lab_target=settings.web_audit_lab_targets)
    sources = [(TailState(path=settings.coraza_audit_log), parse_waf, store_batch)]
    if settings.web_ingress_log:
        sources.append((TailState(path=settings.web_ingress_log), parse_ingress, store_ingress))
    while True:
        backlog = False
        for index, (cursor, parse, store) in enumerate(sources):
            next_cursor = replace(cursor)
            batch = []
            try:
                for line_number, _, line in read_new_lines(next_cursor, max_lines=200):
                    try:
                        record = parse(line)
                        if record is not None:
                            batch.append(record)
                    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, OSError):
                        LOGGER.warning("Invalid Web evidence in %s at line %d", cursor.path, line_number)
                with SessionLocal() as db:
                    store(db, settings.service_control_service_id, batch)
            except (OSError, SQLAlchemyError) as exc:
                LOGGER.warning("Web evidence collection will retry (%s)", type(exc).__name__)
            else:
                sources[index] = (next_cursor, parse, store)
                backlog = backlog or len(batch) == 200
        if not backlog:
            time.sleep(0.15)


if __name__ == "__main__":
    main()
