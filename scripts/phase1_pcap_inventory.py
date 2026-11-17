#!/usr/bin/env python3
"""Read-only inventory of every PCAP shipped in this repository.

No file is modified.  The script uses scapy for packet decoding and the
existing synthetic-dataset labels only as provenance metadata, never as
evidence that the traffic was captured from a real network.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import DNS, IP, IPv6, Raw, TCP, UDP, PcapReader

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "evidence" / "phase1"
FILES = [
    ROOT / "data" / "test_samples" / "phase2_mixed.pcap",
    ROOT / "data" / "test_samples" / "phase2_tls.pcap",
    ROOT / ".staging_dataset" / "pcap" / "http_mixed_200.pcap",
]

HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")
SUSPICIOUS_PATTERNS = {
    "sql_injection": re.compile(rb"union[\s+%]+select|drop[\s+%]+table|waitfor[\s+%]+delay|or[\s+%]+1=1", re.I),
    "xss": re.compile(rb"<script|onerror\s*=|onload\s*=", re.I),
    "path_traversal": re.compile(rb"\.\./|\.\.%2f|%2e%2e|etc/passwd", re.I),
    "command_injection": re.compile(rb"(?:;|\|)\s*(?:cat|id|whoami|uname|ping|wget|curl|nc)\b|<!--#exec", re.I),
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def analyze(path: Path) -> dict:
    packets = 0
    first = None
    last = None
    proto = Counter()
    tcp_flows = set()
    tcp_sessions = set()
    udp_flows = set()
    http_requests = []
    http_responses = 0
    dns_queries = 0
    dns_responses = 0
    tls_records = Counter()
    tls_sni = []
    errors = []
    payload_patterns = Counter()
    packet_hashes = Counter()
    try:
        with PcapReader(str(path)) as reader:
            for pkt in reader:
                packets += 1
                packet_hashes[hashlib.sha256(bytes(pkt)).hexdigest()] += 1
                ts = float(pkt.time)
                first = ts if first is None else min(first, ts)
                last = ts if last is None else max(last, ts)
                if IP in pkt:
                    proto["IPv4"] += 1
                elif IPv6 in pkt:
                    proto["IPv6"] += 1
                if TCP in pkt:
                    proto["TCP"] += 1
                    ip = pkt[IP] if IP in pkt else pkt[IPv6]
                    key = (str(ip.src), int(pkt[TCP].sport), str(ip.dst), int(pkt[TCP].dport))
                    tcp_flows.add(key)
                    tcp_sessions.add(tuple(sorted([(key[0], key[1]), (key[2], key[3])])))
                    raw = bytes(pkt[Raw].load) if Raw in pkt else b""
                    if raw:
                        if raw.startswith(HTTP_METHODS):
                            method, _, rest = raw.partition(b" ")
                            target, _, _ = rest.partition(b" ")
                            host = b""
                            for line in raw.split(b"\r\n"):
                                if line.lower().startswith(b"host:"):
                                    host = line.split(b":", 1)[1].strip()
                                    break
                            http_requests.append(
                                {
                                    "method": method.decode("latin1"),
                                    "target": target.decode("latin1", errors="replace"),
                                    "host": host.decode("latin1", errors="replace"),
                                    "src_ip": str(ip.src),
                                    "src_port": int(pkt[TCP].sport),
                                    "dst_ip": str(ip.dst),
                                    "dst_port": int(pkt[TCP].dport),
                                    "time": iso(ts),
                                }
                            )
                        elif raw.startswith(b"HTTP/"):
                            http_responses += 1
                        for name, pattern in SUSPICIOUS_PATTERNS.items():
                            if pattern.search(raw):
                                payload_patterns[name] += 1
                        if raw[:1] == b"\x16" and len(raw) > 5:
                            # TLS record content type + version
                            tls_records["TLS record"] += 1
                            if raw[5:6] == b"\x01":
                                tls_records["ClientHello"] += 1
                                # SNI is the last host_name extension in the common case.
                                match = re.search(rb"\x00\x00([0-9a-fA-F.]+?)\x00", raw)
                                if match:
                                    tls_sni.append(match.group(1).decode("latin1", errors="replace"))
                            elif raw[5:6] == b"\x02":
                                tls_records["ServerHello"] += 1
                elif UDP in pkt:
                    proto["UDP"] += 1
                    ip = pkt[IP] if IP in pkt else pkt[IPv6]
                    key = (str(ip.src), int(pkt[UDP].sport), str(ip.dst), int(pkt[UDP].dport))
                    udp_flows.add(key)
                    if DNS in pkt:
                        proto["DNS"] += 1
                        if pkt[DNS].qr == 0:
                            dns_queries += 1
                        else:
                            dns_responses += 1
    except Exception as exc:  # noqa: BLE001 - report broken/truncated file
        errors.append(f"{type(exc).__name__}: {exc}")

    return {
        "path": str(path.relative_to(ROOT)),
        "size_bytes": path.stat().st_size,
        "sha256": sha256(path),
        "packet_count": packets,
        "exact_duplicate_packet_groups": sum(1 for count in packet_hashes.values() if count > 1),
        "exact_duplicate_packet_count": sum(count - 1 for count in packet_hashes.values() if count > 1),
        "time_range": {"start": iso(first) if first else None, "end": iso(last) if last else None},
        "protocol_counts": dict(proto),
        "tcp_unidirectional_flows": len(tcp_flows),
        "tcp_bidirectional_sessions": len(tcp_sessions),
        "udp_unidirectional_flows": len(udp_flows),
        "http_request_count": len(http_requests),
        "http_response_count": http_responses,
        "http_methods": dict(Counter(item["method"] for item in http_requests)),
        "http_hosts": dict(Counter(item["host"] for item in http_requests if item["host"]).most_common(10)),
        "http_sample_requests": http_requests[:8],
        "dns_query_count": dns_queries,
        "dns_response_count": dns_responses,
        "tls_records": dict(tls_records),
        "tls_sni_samples": sorted(set(tls_sni))[:10],
        "suspicious_payload_patterns": dict(payload_patterns),
        "parse_errors": errors,
    }


def load_labels() -> dict:
    http_labels = []
    dns_labels = []
    http_path = ROOT / ".staging_dataset" / "labels" / "http_labels.jsonl"
    dns_path = ROOT / ".staging_dataset" / "labels" / "dns_labels.jsonl"
    if http_path.is_file():
        for line in http_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                http_labels.append(json.loads(line))
    if dns_path.is_file():
        for line in dns_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                dns_labels.append(json.loads(line))
    return {"http": http_labels, "dns": dns_labels}


def label_summary(labels: dict) -> dict:
    http = labels["http"]
    dns = labels["dns"]
    return {
        "http_label_count": len(http),
        "http_scenarios": dict(Counter(item.get("scenario") for item in http)),
        "http_attack_types": dict(Counter(item.get("attack_type") for item in http)),
        "http_sources": dict(Counter(item.get("src_ip") for item in http)),
        "http_attack_samples": [
            {
                "http_id": item.get("http_id"),
                "scenario": item.get("scenario"),
                "attack_type": item.get("attack_type"),
                "src_ip": item.get("src_ip"),
                "dst_ip": item.get("dst_ip"),
                "method": item.get("method"),
                "uri": item.get("uri"),
                "status": item.get("status"),
                "attack_succeeded": item.get("attack_succeeded"),
            }
            for item in http
            if item.get("label") != "benign"
        ][:12],
        "dns_label_count": len(dns),
        "dns_scenarios": dict(Counter(item.get("scenario") for item in dns)),
        "dns_attack_types": dict(Counter(item.get("attack_type") for item in dns)),
        "dns_attack_samples": [
            {
                "dns_id": item.get("dns_id"),
                "scenario": item.get("scenario"),
                "attack_type": item.get("attack_type"),
                "src_ip": item.get("src_ip"),
                "query": item.get("query"),
                "qtype": item.get("qtype"),
                "rcode": item.get("rcode"),
            }
            for item in dns
            if item.get("label") != "benign"
        ][:8],
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    labels = load_labels()
    reports = [analyze(path) for path in FILES]
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "read_only": True,
        "files": reports,
        "duplicate_by_sha256": {},
        "labels": label_summary(labels),
        "notes": [
            "phase2_mixed.pcap and .staging_dataset/pcap/http_mixed_200.pcap share the same SHA256; they are duplicate copies, not independent scenarios.",
            "phase2_tls.pcap has no independent generation record and is classified as an unknown-provenance artificial TLS fixture.",
            "No PCAP was generated, downloaded, modified, or replaced by this inventory.",
        ],
    }
    by_hash: dict[str, list[str]] = defaultdict(list)
    for item in reports:
        by_hash[item["sha256"]].append(item["path"])
    payload["duplicate_by_sha256"] = {key: value for key, value in by_hash.items() if len(value) > 1}
    (OUT / "pcap_inventory.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({"files": len(reports), "packets": sum(x["packet_count"] for x in reports)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
