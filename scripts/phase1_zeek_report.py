#!/usr/bin/env python3
"""Summarize Phase-1 offline Zeek logs and run the existing adapter."""

from __future__ import annotations

import json
import uuid
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence" / "phase1"


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    if not path.is_file():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def summarize_dir(directory: Path) -> dict:
    conn = read_jsonl(directory / "conn.log")
    dns = read_jsonl(directory / "dns.log")
    http = read_jsonl(directory / "http.log")
    ssl = read_jsonl(directory / "ssl.log")

    scan_candidates = []
    by_src: dict[str, set] = {}
    for item in conn:
        if str(item.get("conn_state")) in {"S0", "REJ", "RSTO", "RSTR"}:
            by_src.setdefault(str(item.get("id.orig_h")), set()).add(item.get("id.resp_p"))
    for src, ports in by_src.items():
        if len(ports) >= 20:
            scan_candidates.append({"src_ip": src, "unique_dst_ports": len(ports), "ports_sample": sorted(ports)[:20]})

    attack_like_http = [
        item
        for item in http
        if any(
            token in str(item.get("uri") or "").lower()
            for token in ("union", "select", "<script", "onerror", "../", "%2e", "etc/passwd", "whoami", "cat ")
        )
    ]

    return {
        "directory": str(directory.relative_to(ROOT)),
        "conn_count": len(conn),
        "conn_unique_uid": len({item.get("uid") for item in conn}),
        "conn_protocols": dict(Counter(item.get("proto") for item in conn)),
        "conn_services": dict(Counter(item.get("service") for item in conn)),
        "conn_states": dict(Counter(item.get("conn_state") for item in conn)),
        "conn_direction": {
            "local_orig_true": sum(1 for item in conn if item.get("local_orig")),
            "local_resp_true": sum(1 for item in conn if item.get("local_resp")),
        },
        "conn_sample": conn[:5],
        "dns_count": len(dns),
        "dns_queries": sum(1 for item in dns if item.get("opcode_name") == "query" or item.get("rcode") is None),
        "dns_rcodes": dict(Counter(item.get("rcode") for item in dns)),
        "dns_qtypes": dict(Counter(item.get("qtype_name") for item in dns)),
        "dns_sample": dns[:5],
        "http_count": len(http),
        "http_methods": dict(Counter(item.get("method") for item in http)),
        "http_hosts": dict(Counter(item.get("host") for item in http).most_common(10)),
        "http_status": dict(Counter(item.get("status_code") for item in http)),
        "http_attack_like": len(attack_like_http),
        "http_attack_samples": [
            {"uri": item.get("uri"), "method": item.get("method"), "host": item.get("host"), "status": item.get("status_code")}
            for item in attack_like_http[:10]
        ],
        "ssl_count": len(ssl),
        "ssl_sample": ssl[:5],
        "tls_sni": sorted({item.get("server_name") for item in ssl if item.get("server_name")}),
        "scan_candidates": scan_candidates,
    }


def adapter_counts(directory: Path) -> dict:
    from backend.detection.adapters import parse_zeek

    result = parse_zeek(directory, str(uuid.uuid4()))
    return {
        "events": len(result.events),
        "alert_count": result.alert_count,
        "event_counts": result.event_counts,
        "parse_errors": result.parse_errors,
        "raw_event_count": result.raw_event_count,
        "labels": dict(Counter(item.label for item in result.events)),
        "event_types": dict(Counter(item.event_type for item in result.events)),
    }


def main() -> int:
    EVID.mkdir(parents=True, exist_ok=True)
    mixed = summarize_dir(EVID / "zeek" / "mixed")
    tls = summarize_dir(EVID / "zeek" / "tls")
    mixed["adapter"] = adapter_counts(EVID / "zeek" / "mixed")
    tls["adapter"] = adapter_counts(EVID / "zeek" / "tls")
    versions = {}
    compose_report = EVID / "compose_engines_report.json"
    if compose_report.is_file():
        for item in json.loads(compose_report.read_text(encoding="utf-8")).get("results", []):
            if item.get("engine") == "zeek":
                versions[item["label"]] = item.get("engine_version")
    payload = {
        "engine_version_by_pcap": versions,
        "mixed": mixed,
        "tls": tls,
        "notes": [
            "Zeek protocol log counts are telemetry, not attack counts.",
            "phase2_mixed.pcap contains no TLS application flow; ssl.log is absent by design.",
            "phase2_tls.pcap contains a TLS handshake and encrypted records; only metadata is available.",
        ],
    }
    (EVID / "zeek_report.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "mixed_conn": mixed["conn_count"],
                "mixed_http": mixed["http_count"],
                "mixed_dns": mixed["dns_count"],
                "mixed_events": mixed["adapter"]["events"],
                "tls_ssl": tls["ssl_count"],
                "tls_sni": tls["tls_sni"],
                "tls_events": tls["adapter"]["events"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
