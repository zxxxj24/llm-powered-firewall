"""Translate one live engine log record into a unified SecurityEvent.

The builders deliberately reuse the phase-2 adapters so an online EVE/Zeek/
Coraza record and its offline counterpart carry the same rule semantics.  The
only differences are provenance fields (collector, ingress interface, traffic
direction, ingest time and raw reference) and deterministic event IDs for
idempotent replay.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from backend.detection.adapters import (
    _int_or_none,
    build_coraza_event,
    build_suricata_alert_event,
    build_suricata_telemetry_event,
    build_zeek_event,
)
from backend.models.security_event import SecurityEvent


@dataclass
class EventMeta:
    collector: str
    ingest_time: datetime
    ingress_interface: str | None = None
    traffic_direction: str | None = None
    raw_ref: str | None = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def event_id_for(source: str, file_key: str, offset: int, raw_line: str) -> str:
    digest = hashlib.sha256(f"{source}|{file_key}|{offset}|{raw_line}".encode("utf-8")).hexdigest()
    return f"rt:{source}:{digest[:32]}"


def apply_meta(event: SecurityEvent, meta: EventMeta) -> SecurityEvent:
    event.collector = meta.collector
    event.ingest_time = meta.ingest_time
    event.ingress_interface = meta.ingress_interface
    event.traffic_direction = meta.traffic_direction
    event.raw_ref = meta.raw_ref
    return event


def suricata_direction(record: dict[str, Any], interface_map: dict[str, str]) -> str | None:
    interface = str(record.get("in_iface") or "")
    if interface in interface_map:
        return interface_map[interface]
    direction = str(record.get("direction") or "").lower()
    if direction == "to_server":
        return "lan_to_wan"
    if direction == "to_client":
        return "wan_to_lan"
    return None


def suricata_event(
    record: dict[str, Any],
    *,
    offset: int,
    raw_line: str,
    file_key: str,
    index: int,
    meta: EventMeta,
    ingest_flow: bool = False,
) -> SecurityEvent | None:
    event_type = str(record.get("event_type", ""))
    if event_type == "alert":
        event = build_suricata_alert_event(
            record,
            index,
            event_id_for("suricata", file_key, offset, raw_line),
            file_key,
        )
        return apply_meta(event, meta) if event is not None else None
    if not ingest_flow:
        return None
    event = build_suricata_telemetry_event(
        record,
        index,
        event_id_for("suricata", file_key, offset, raw_line),
        "eve.json",
    )
    return apply_meta(event, meta) if event is not None else None


def zeek_event(
    record: dict[str, Any],
    *,
    filename: str,
    offset: int,
    raw_line: str,
    file_key: str,
    index: int,
    meta: EventMeta,
) -> SecurityEvent:
    event_type = {
        "conn.log": "network_connection",
        "dns.log": "dns_query",
        "ssl.log": "tls_session",
        "http.log": "http_request",
    }[filename]
    event = build_zeek_event(
        record,
        filename,
        event_type,
        index,
        event_id_for("zeek", file_key, offset, raw_line),
    )
    return apply_meta(event, meta)


def zeek_traffic_direction(
    record: dict[str, Any],
    local_networks: list[Any] | None = None,
) -> str | None:
    """Classify direction from the configured protected LAN.

    Zeek's ``local_orig``/``local_resp`` depend on ``Site::local_nets`` and can
    both be true in a laboratory where the external prefix is also visible;
    the collector therefore prefers its own explicit local-network list.
    """

    import ipaddress

    networks = []
    for item in local_networks or []:
        try:
            networks.append(ipaddress.ip_network(str(item), strict=False))
        except ValueError:
            continue
    if networks:
        try:
            src = ipaddress.ip_address(str(record.get("id.orig_h") or ""))
            dst = ipaddress.ip_address(str(record.get("id.resp_h") or ""))
        except ValueError:
            src = dst = None
        if src is not None and dst is not None:
            src_local = any(src in network for network in networks)
            dst_local = any(dst in network for network in networks)
            if src_local and not dst_local:
                return "lan_to_wan"
            if dst_local and not src_local:
                return "wan_to_lan"
            if src_local and dst_local:
                return "lan_to_lan"
            return None

    local_orig = bool(record.get("local_orig"))
    local_resp = bool(record.get("local_resp"))
    if local_orig and not local_resp:
        return "lan_to_wan"
    if local_resp and not local_orig:
        return "wan_to_lan"
    if local_orig and local_resp:
        return "lan_to_lan"
    return None


def coraza_event(
    record: dict[str, Any],
    *,
    offset: int,
    raw_line: str,
    file_key: str,
    index: int,
    meta: EventMeta,
) -> SecurityEvent:
    transaction = record.get("transaction") or {}
    request = transaction.get("request") or {}
    response = transaction.get("response") or record.get("response") or {}
    status = _int_or_none(response.get("status")) or _int_or_none(
        response.get("http_code")
    )
    event = build_coraza_event(
        record,
        index,
        event_id_for("coraza", file_key, offset, raw_line),
        status,
        str(request.get("method") or ""),
        str(request.get("uri") or ""),
        file_key,
    )
    return apply_meta(event, meta)
