"""Adapt engine-native logs to the phase-1 unified security event.

Adapters never overwrite the native record: every parsed event stores the
complete record under raw_data["record"] together with the raw filename and
record index.  Label semantics are deliberately conservative:

* Suricata: only ``event_type=alert`` becomes an attack event.
* Zeek: telemetry is ``unknown`` (context, not a verdict); never attack.
* Coraza: a CRS/rule match is ``attack``; a clean transaction is ``normal``.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.models.security_event import SecurityEvent
from backend.policy.confidence import (
    classify_coraza,
    classify_suricata,
    classify_zeek_telemetry,
)


class AdapterError(Exception):
    pass


@dataclass
class AdapterResult:
    events: list[SecurityEvent] = field(default_factory=list)
    alert_count: int = 0
    parse_errors: list[str] = field(default_factory=list)
    event_counts: dict[str, int] = field(default_factory=dict)
    raw_event_count: int = 0
    raw_files: list[str] = field(default_factory=list)


def _event_id(engine: str, task_id: str, suffix: str) -> str:
    value = f"{engine}:{task_id}:{suffix}"
    if len(value) <= 128:
        return value
    return value[:128]


def _parse_time(value: Any) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip().replace("Z", "+00:00")
        # Suricata emits +0000 (no colon); Python 3.10's fromisoformat rejects it.
        text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise AdapterError(f"invalid event time: {value!r}") from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    raise AdapterError(f"invalid event time: {value!r}")


def _int_or_none(value: Any) -> int | None:
    try:
        if value is None or value == "":
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def _raw(engine: str, filename: str, index: int, record: dict[str, Any]) -> dict[str, Any]:
    return {
        "engine": engine,
        "raw_file": filename,
        "raw_record_index": index,
        "record": record,
    }


def _json_lines(path: Path, parse_errors: list[str]) -> list[dict[str, Any]]:
    if not path.is_file():
        raise AdapterError(f"raw log not found: {path.name}")
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, line in enumerate(handle, start=1):
            text = line.strip()
            if not text:
                continue
            try:
                value = json.loads(text)
            except json.JSONDecodeError as exc:
                parse_errors.append(f"{path.name}:{line_number}: {exc.msg}")
                continue
            if isinstance(value, dict):
                records.append(value)
            else:
                parse_errors.append(f"{path.name}:{line_number}: record is not an object")
    return records


def _attack_type_from_signature(signature: str) -> str:
    text = signature.lower()
    if "scan" in text:
        return "port_scan"
    if "sql" in text or "sqli" in text:
        return "sql_injection"
    if "xss" in text or "script" in text:
        return "xss"
    if "traversal" in text or "passwd" in text:
        return "path_traversal"
    if "command" in text or "shell" in text:
        return "command_injection"
    return "network_signature"


def _severity_from_priority(priority: Any) -> int:
    try:
        value = int(priority)
    except (TypeError, ValueError):
        return 4
    return {1: 9, 2: 7, 3: 4}.get(value, 4)


def _suricata_action_verdict(alert: dict[str, Any]) -> tuple[str, str]:
    raw = str(alert.get("action", "")).strip().lower()
    if raw in {"blocked", "block", "drop", "dropped"}:
        return "block", "dropped"
    if raw in {"allowed", "allow", "pass", "accepted"}:
        return "alert", "accepted"
    return "alert", "unknown"


def build_suricata_alert_event(
    record: dict[str, Any],
    index: int,
    event_id: str,
    raw_file: str = "eve.json",
) -> SecurityEvent | None:
    """Build one unified event from a Suricata EVE alert record.

    Shared by the offline task adapter and the realtime collector so both paths
    preserve the same field semantics.
    """

    if str(record.get("event_type", "")) != "alert":
        return None
    alert = record.get("alert") or {}
    signature = str(alert.get("signature", "unknown"))
    event_time = _parse_time(record.get("timestamp"))
    src_ip = record.get("src_ip")
    dst_ip = record.get("dest_ip") or record.get("dst_ip")
    direction = "inbound" if str(record.get("direction", "")).lower() == "to_client" else "outbound"
    action, verdict = _suricata_action_verdict(alert)
    decision = classify_suricata(alert.get("signature_id"), signature, alert.get("action"))
    # An alert on HTTP traffic carries the actual request in eve.json.  Without
    # it the analyst only sees a signature *name* and has to trust the label,
    # which is exactly how a clear SQLi turns into a low-confidence "suspicious".
    http = record.get("http") or {}
    http_evidence = (
        {
            "method": http.get("http_method"),
            "host": http.get("hostname"),
            "uri": http.get("url"),
            "status": http.get("status"),
            "user_agent": http.get("http_user_agent"),
            "content_type": http.get("http_content_type"),
        }
        if http
        else None
    )
    return SecurityEvent(
        event_id=event_id,
        event_time=event_time,
        source="suricata",
        event_type="ids_alert",
        protocol=str(record.get("proto") or "").upper() or None,
        src_ip=str(src_ip) if src_ip else None,
        src_port=_int_or_none(record.get("src_port")),
        dst_ip=str(dst_ip) if dst_ip else None,
        dst_port=_int_or_none(record.get("dest_port", record.get("dst_port"))),
        direction=direction,
        severity=_severity_from_priority(alert.get("severity")),
        label="attack",
        attack_type=_attack_type_from_signature(signature),
        action=action,
        verdict=verdict,
        confidence=decision.confidence,
        event_confidence=decision.confidence,
        decision_route=decision.route,
        analysis_status="not_required",
        flow_id=str(record.get("flow_id")) if record.get("flow_id") is not None else None,
        suricata_flow_id=(
            str(record.get("flow_id")) if record.get("flow_id") is not None else None
        ),
        raw_data=_raw("suricata", raw_file, index, record),
        normalized_data={
            "engine": "suricata",
            "assessment": "signature_alert",
            "signature": signature,
            "signature_id": alert.get("signature_id"),
            "category": alert.get("category"),
            "action": alert.get("action"),
            "priority": alert.get("severity"),
            "platform_confidence": decision.confidence,
            "decision_route": decision.route,
            "decision_reason": decision.reason,
            "flow_id": record.get("flow_id"),
            "raw_file": raw_file,
            "raw_record_index": index,
            "http": http_evidence,
        },
    )


def build_suricata_telemetry_event(
    record: dict[str, Any],
    index: int,
    event_id: str,
    raw_file: str = "eve.json",
) -> SecurityEvent | None:
    """Build a telemetry event for Suricata flow/dns/http/tls.

    Only these four event types are normalized; fileinfo/stats remain raw-file
    only.  Full native records stay in ``raw_data.record``.
    """

    event_type = str(record.get("event_type", ""))
    mapped = {
        "flow": "network_flow",
        "dns": "dns_query",
        "http": "http_request",
        "tls": "tls_session",
    }.get(event_type)
    if mapped is None:
        return None

    flow = record.get("flow") or {}
    tcp = record.get("tcp") or {}
    dns = record.get("dns") or {}
    http = record.get("http") or {}
    tls = record.get("tls") or {}
    src_ip = record.get("src_ip")
    dst_ip = record.get("dest_ip") or record.get("dst_ip")
    flow_id = str(record.get("flow_id")) if record.get("flow_id") is not None else None
    normalized: dict[str, Any] = {
        "engine": "suricata",
        "assessment": "telemetry_only",
        "app_proto": record.get("app_proto"),
        "in_iface": record.get("in_iface"),
        "flow_id": flow_id,
        "pcap_cnt": record.get("pcap_cnt"),
        "flow_state": flow.get("state"),
        "flow_reason": flow.get("reason"),
        "flow_start": flow.get("start"),
        "flow_end": flow.get("end"),
        "flow_age": flow.get("age"),
        "flow_alerted": flow.get("alerted"),
        "pkts_toserver": flow.get("pkts_toserver"),
        "pkts_toclient": flow.get("pkts_toclient"),
        "bytes_toserver": flow.get("bytes_toserver"),
        "bytes_toclient": flow.get("bytes_toclient"),
        "tcp_state": tcp.get("state"),
        "tcp_flags": tcp.get("tcp_flags"),
        "raw_file": raw_file,
        "raw_record_index": index,
    }
    if event_type == "dns":
        normalized.update(
            {
                "dns_type": dns.get("type"),
                "dns_id": dns.get("id"),
                "query": dns.get("rrname"),
                "qtype": dns.get("rrtype"),
                "rcode": dns.get("rcode"),
                "answers": dns.get("answers"),
                "tx_id": record.get("tx_id"),
            }
        )
    elif event_type == "http":
        normalized.update(
            {
                "method": http.get("http_method"),
                "host": http.get("hostname"),
                "uri": http.get("url"),
                "status": http.get("status"),
                "user_agent": http.get("http_user_agent"),
                "content_type": http.get("http_content_type"),
                "http_protocol": http.get("protocol"),
                "length": http.get("length"),
                "tx_id": record.get("tx_id"),
            }
        )
    elif event_type == "tls":
        normalized.update(
            {
                "sni": tls.get("sni"),
                "version": tls.get("version"),
                "subject": tls.get("subject"),
                "issuer": tls.get("issuer"),
                "fingerprint": tls.get("fingerprint"),
                "serial": tls.get("serial"),
                "notbefore": tls.get("notbefore"),
                "notafter": tls.get("notafter"),
                "ja3": tls.get("ja3"),
                "ja3s": tls.get("ja3s"),
            }
        )
    return SecurityEvent(
        event_id=event_id,
        event_time=_parse_time(record.get("timestamp")),
        source="suricata",
        event_type=mapped,
        protocol=str(record.get("proto") or "").upper() or None,
        src_ip=str(src_ip) if src_ip else None,
        src_port=_int_or_none(record.get("src_port")),
        dst_ip=str(dst_ip) if dst_ip else None,
        dst_port=_int_or_none(record.get("dest_port", record.get("dst_port"))),
        direction="inbound" if str(record.get("direction", "")).lower() == "to_client" else "outbound",
        severity=0,
        label="unknown",
        attack_type=None,
        action="observe",
        verdict="unknown",
        confidence=0.05,
        event_confidence=0.05,
        decision_route="record",
        analysis_status="not_required",
        flow_id=flow_id,
        suricata_flow_id=flow_id,
        raw_data=_raw("suricata", raw_file, index, record),
        normalized_data=normalized,
    )


def parse_suricata(raw_dir: Path, task_id: str) -> AdapterResult:
    parse_errors: list[str] = []
    eve_path = raw_dir / "eve.json"
    records = _json_lines(eve_path, parse_errors)
    result = AdapterResult(parse_errors=parse_errors, raw_event_count=len(records))
    result.raw_files = sorted(p.name for p in raw_dir.iterdir() if p.is_file())

    for index, record in enumerate(records):
        event_type = str(record.get("event_type", ""))
        result.event_counts[event_type] = result.event_counts.get(event_type, 0) + 1
        try:
            if event_type == "alert":
                event = build_suricata_alert_event(
                    record,
                    index,
                    _event_id("suricata", task_id, str(index)),
                    eve_path.name,
                )
            else:
                event = build_suricata_telemetry_event(
                    record,
                    index,
                    _event_id("suricata", task_id, str(index)),
                    eve_path.name,
                )
            if event is not None:
                event.collector = "offline"
                result.events.append(event)
                if event.event_type == "ids_alert":
                    result.alert_count += 1
        except Exception as exc:  # noqa: BLE001 - retain a parse error, continue
            parse_errors.append(f"{eve_path.name}:{index}: {exc}")

    return result


def build_zeek_event(
    record: dict[str, Any],
    filename: str,
    event_type: str,
    index: int,
    event_id: str,
) -> SecurityEvent:
    """Build one unified event from a Zeek JSON log record.

    Zeek remains telemetry-only here.  The realtime policy detector is a
    separate component that may derive a *behaviour anomaly* event; it never
    changes the semantics of these protocol records.
    """

    event_time = _parse_time(record.get("ts"))
    src_ip = record.get("id.orig_h")
    dst_ip = record.get("id.resp_h")
    normalized: dict[str, Any] = {
        "engine": "zeek",
        "log_type": filename.removesuffix(".log"),
        "assessment": "telemetry_only",
        "uid": record.get("uid"),
        "raw_file": filename,
        "raw_record_index": index,
    }
    if filename == "conn.log":
        normalized.update(
            {
                "service": record.get("service"),
                "duration": record.get("duration"),
                "orig_bytes": record.get("orig_bytes"),
                "resp_bytes": record.get("resp_bytes"),
                "conn_state": record.get("conn_state"),
            }
        )
    elif filename == "dns.log":
        normalized.update(
            {
                "query": record.get("query"),
                "qtype": record.get("qtype"),
                "rcode": record.get("rcode"),
                "answers": record.get("answers"),
            }
        )
    elif filename == "ssl.log":
        normalized.update(
            {
                "version": record.get("version"),
                "sni": record.get("server_name"),
                "cipher": record.get("cipher"),
                "subject": record.get("subject"),
                "issuer": record.get("issuer"),
                "validation_status": record.get("validation_status"),
            }
        )
    elif filename == "http.log":
        normalized.update(
            {
                "method": record.get("method"),
                "uri": record.get("uri"),
                "host": record.get("host"),
                "status_code": record.get("status_code"),
            }
        )

    uid = record.get("uid")
    decision = classify_zeek_telemetry()
    return SecurityEvent(
        event_id=event_id,
        event_time=event_time,
        source="zeek",
        event_type=event_type,
        protocol=str(
            record.get("proto") or ("TCP" if filename in {"http.log", "ssl.log"} else "")
        ).upper()
        or None,
        src_ip=str(src_ip) if src_ip else None,
        src_port=_int_or_none(record.get("id.orig_p")),
        dst_ip=str(dst_ip) if dst_ip else None,
        dst_port=_int_or_none(record.get("id.resp_p")),
        direction=(
            "outbound" if record.get("local_orig") else ("inbound" if record.get("local_resp") else None)
        ),
        severity=0,
        label="unknown",
        attack_type=None,
        action="observe",
        verdict="unknown",
        confidence=decision.confidence,
        event_confidence=decision.confidence,
        decision_route=decision.route,
        analysis_status="not_required",
        zeek_uid=str(uid) if uid else None,
        raw_data=_raw("zeek", filename, index, record),
        normalized_data={
            **normalized,
            "platform_confidence": decision.confidence,
            "decision_route": decision.route,
            "decision_reason": decision.reason,
        },
    )


def parse_zeek(raw_dir: Path, task_id: str) -> AdapterResult:
    parse_errors: list[str] = []
    conn_path = raw_dir / "conn.log"
    if not conn_path.is_file():
        raise AdapterError("Zeek conn.log was not generated")

    result = AdapterResult()
    files = {
        "conn.log": "network_connection",
        "dns.log": "dns_query",
        "ssl.log": "tls_session",
        "http.log": "http_request",
    }
    for filename, event_type in files.items():
        path = raw_dir / filename
        if not path.is_file():
            continue
        records = _json_lines(path, parse_errors)
        result.raw_event_count += len(records)
        result.event_counts[filename] = len(records)
        for index, record in enumerate(records):
            try:
                event = build_zeek_event(
                    record,
                    filename,
                    event_type,
                    index,
                    _event_id("zeek", task_id, f"{filename.removesuffix('.log')}-{index}"),
                )
                event.collector = "offline"
                result.events.append(event)
            except Exception as exc:  # noqa: BLE001
                parse_errors.append(f"{filename}:{index}: {exc}")

    result.raw_files = sorted(p.name for p in raw_dir.iterdir() if p.is_file())
    return result


_CRS_ID_RE = re.compile(r'\[id "(\d+)"\]')
_CRS_MSG_RE = re.compile(r'\[msg "([^"]*)"\]')
_CRS_SEVERITY_RE = re.compile(r'\[severity "([^"]*)"\]')
_SEVERITY_MAP = {"critical": 9, "error": 7, "warning": 5, "notice": 3}


def _attack_type_from_rules(rule_ids: list[str]) -> str | None:
    ids = {rule_id for rule_id in rule_ids if rule_id != "949110"}
    for prefix, attack_type in (
        ("942", "sql_injection"),
        ("941", "xss"),
        ("932", "command_injection"),
        ("930", "path_traversal"),
        ("913", "info_probe"),
        ("900", "waf_rule_match"),
    ):
        if any(rule_id.startswith(prefix) for rule_id in ids):
            return attack_type
    return "waf_rule_match" if ids else None


def _trusted_proxy_networks(extra: list[str] | None = None):
    values: list[str] = []
    try:
        from backend.core.config import get_settings

        values.extend(
            item.strip()
            for item in get_settings().coraza_trusted_proxies.split(",")
            if item.strip()
        )
    except Exception:
        pass
    values.extend(extra or [])
    networks = []
    for value in values:
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return networks


def _header_value(headers: dict[str, Any], name: str) -> str | None:
    wanted = name.lower()
    for key, value in (headers or {}).items():
        if str(key).lower() == wanted:
            if isinstance(value, (list, tuple)):
                return ", ".join(str(item) for item in value)
            return str(value)
    return None


def resolve_coraza_client_ip(
    transaction: dict[str, Any],
    trusted_proxies: list[str] | None = None,
) -> tuple[str | None, str, str | None]:
    """Return (client_ip, source, forwarded_for).

    The audit ``client_ip`` is the direct peer.  Forwarded headers are used
    only when that peer is inside an explicitly configured trusted-proxy CIDR.
    """

    peer = transaction.get("client_ip")
    peer_text = str(peer) if peer else None
    headers = ((transaction.get("request") or {}).get("headers") or {})
    forwarded = _header_value(headers, "x-forwarded-for")
    networks = _trusted_proxy_networks(trusted_proxies)
    if peer_text and networks:
        try:
            peer_address = ipaddress.ip_address(peer_text)
        except ValueError:
            peer_address = None
        if peer_address is not None and any(peer_address in network for network in networks):
            if forwarded:
                candidate = forwarded.split(",")[0].strip()
                try:
                    return str(ipaddress.ip_address(candidate)), "trusted_proxy", forwarded
                except ValueError:
                    return peer_text, "trusted_proxy_invalid_forwarded", forwarded
            return peer_text, "trusted_proxy_no_forwarded", None
    return peer_text, "direct_peer", forwarded


def build_coraza_event(
    record: dict[str, Any],
    index: int,
    event_id: str,
    http_status: int | None,
    request_method: str = "",
    request_path: str = "",
    raw_file: str = "audit.log",
    trusted_proxies: list[str] | None = None,
) -> SecurityEvent:
    """Build one unified event from a Coraza JSON audit record."""

    transaction = record.get("transaction") or {}
    request = transaction.get("request") or {}
    response = transaction.get("response") or {}
    messages = record.get("messages") or []
    # Prefer the per-transaction response status.  A task-level status is only
    # a fallback for interrupted transactions whose audit response is 0.
    audit_status = _int_or_none(response.get("status"))
    status = audit_status if audit_status and audit_status > 0 else (
        int(http_status) if http_status and int(http_status) > 0 else None
    )
    interrupted = bool(transaction.get("is_interrupted"))
    rule_ids: list[str] = []
    parsed_messages: list[dict[str, Any]] = []
    severity = 0
    for message in messages:
        text = str(message.get("error_message") or "")
        rule_match = _CRS_ID_RE.search(text)
        msg_match = _CRS_MSG_RE.search(text)
        sev_match = _CRS_SEVERITY_RE.search(text)
        rule_id = rule_match.group(1) if rule_match else ""
        if rule_id:
            rule_ids.append(rule_id)
        sev_text = sev_match.group(1).lower() if sev_match else ""
        severity = max(severity, _SEVERITY_MAP.get(sev_text, 4))
        parsed_messages.append(
            {
                "rule_id": rule_id or None,
                "message": msg_match.group(1) if msg_match else text[:500],
                "severity": sev_text or None,
                "raw": text,
            }
        )

    # The anomaly-evaluation rule is a consequence; prefer a concrete
    # application-attack rule when one is present.
    attack_type = _attack_type_from_rules(rule_ids)

    if interrupted:
        outcome = "blocked"
        action, verdict = "block", "rejected"
    elif messages:
        outcome = "alert"
        action, verdict = "alert", "accepted" if status is not None and status < 500 else "unknown"
    elif status is not None and status >= 500:
        outcome = "unknown"
        action, verdict = "allow", "unknown"
    else:
        outcome = "allowed"
        action, verdict = "allow", "accepted"

    label = (
        "attack"
        if messages or interrupted
        else ("unknown" if status is not None and status >= 500 else "normal")
    )
    if not severity and label == "attack":
        severity = 5
    if label != "attack":
        severity = 0

    decision = classify_coraza(rule_ids, interrupted)
    timestamp = transaction.get("unix_timestamp")
    if timestamp:
        # Coraza uses nanoseconds; tolerate seconds too.
        seconds = (
            float(timestamp) / 1_000_000_000
            if float(timestamp) > 10_000_000_000
            else float(timestamp)
        )
        event_time = datetime.fromtimestamp(seconds, tz=timezone.utc)
    else:
        event_time = _parse_time(transaction.get("timestamp"))

    client_ip, client_ip_source, forwarded_for = resolve_coraza_client_ip(
        transaction, trusted_proxies
    )
    transaction_id = transaction.get("id") or transaction.get("transaction_id")
    host_ip = transaction.get("host_ip")
    host_port = transaction.get("host_port")
    request_headers = request.get("headers") or {}
    request_args = request.get("args") or {}
    response_headers = response.get("headers") or {}
    request_body = request.get("body")
    response_body = response.get("body")
    return SecurityEvent(
        event_id=event_id,
        event_time=event_time,
        source="coraza",
        event_type="http_request",
        protocol="TCP",
        src_ip=str(client_ip) if client_ip else None,
        src_port=_int_or_none(transaction.get("client_port")) or None,
        dst_ip=str(host_ip) if host_ip else None,
        dst_port=_int_or_none(host_port) or None,
        direction="request",
        severity=severity,
        label=label,
        attack_type=attack_type,
        action=action,
        verdict=verdict,
        confidence=decision.confidence,
        event_confidence=decision.confidence,
        decision_route=decision.route,
        analysis_status="not_required",
        coraza_transaction_id=(
            str(transaction_id) if transaction_id is not None else None
        ),
        raw_data=_raw("coraza", raw_file, index, record),
        normalized_data={
            "engine": "coraza",
            "assessment": "waf_rule_match" if messages else "waf_pass",
            "method": request.get("method") or request_method,
            "uri": request.get("uri") or request_path,
            "host": _header_value(request_headers, "host"),
            "transaction_id": str(transaction_id) if transaction_id is not None else None,
            "client_ip": str(client_ip) if client_ip else None,
            "client_ip_source": client_ip_source,
            "forwarded_for": forwarded_for,
            "dst_ip": str(host_ip) if host_ip else None,
            "dst_port": _int_or_none(host_port) or None,
            "http_status": status,
            "http_status_known": status is not None,
            "response_status": response.get("status"),
            "request_headers": request_headers,
            "request_args": request_args,
            "request_body_length": request.get("length")
            if request.get("length") is not None
            else (len(request_body) if isinstance(request_body, str) else None),
            "response_headers": response_headers,
            "response_body_length": len(response_body) if isinstance(response_body, str) else None,
            "outcome": outcome,
            "blocked": interrupted,
            "rule_ids": sorted(set(rule_ids)),
            "messages": parsed_messages,
            "platform_confidence": decision.confidence,
            "decision_route": decision.route,
            "decision_reason": decision.reason,
            "raw_file": raw_file,
            "raw_record_index": index,
        },
    )


def parse_coraza(
    raw_dir: Path,
    task_id: str,
    http_status: int | None,
    request_method: str,
    request_path: str,
    trusted_proxies: list[str] | None = None,
) -> AdapterResult:
    audit_path = raw_dir / "audit.log"
    parse_errors: list[str] = []
    records = _json_lines(audit_path, parse_errors)
    if not records:
        raise AdapterError("Coraza audit.log was not generated or is empty")

    result = AdapterResult(parse_errors=parse_errors, raw_event_count=len(records))
    result.raw_files = sorted(p.name for p in raw_dir.iterdir() if p.is_file())
    result.event_counts["audit"] = len(records)

    for index, record in enumerate(records):
        event = build_coraza_event(
            record,
            index,
            _event_id("coraza", task_id, str(index)),
            http_status,
            request_method,
            request_path,
            audit_path.name,
            trusted_proxies,
        )
        event.collector = "offline"
        result.events.append(event)
        if event.label == "attack":
            result.alert_count += 1

    return result
