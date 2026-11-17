#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Validate the generated dataset: pcap, EVE JSON, Zeek TSV, labels."""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

try:
    from scapy.all import DNS, IP, TCP, UDP, Raw, rdpcap
except ImportError:
    deps = Path(__file__).resolve().parent.parent / ".deps"
    sys.path.insert(0, str(deps))
    from scapy.all import DNS, IP, TCP, UDP, Raw, rdpcap


def fail(msg: str) -> None:
    print("FAIL:", msg)
    raise SystemExit(1)


def parse_http(raw: bytes) -> tuple[str, dict[str, str], bytes] | None:
    if b"\r\n\r\n" not in raw:
        return None
    head, body = raw.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    if not lines or " " not in lines[0]:
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return lines[0], headers, body


def main() -> None:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    root = root.resolve()
    pcap_path = root / "pcap" / "http_mixed_200.pcap"
    if not pcap_path.exists():
        fail(f"missing {pcap_path}")

    packets = rdpcap(str(pcap_path))
    if len(packets) < 2000:
        fail(f"too few packets: {len(packets)}")
    times = [float(p.time) for p in packets]
    if times != sorted(times):
        fail("pcap timestamps are not sorted")

    payloads: dict[tuple[str, int, str, int], bytes] = {}
    dns_queries = dns_responses = 0
    scan_syns = 0
    for p in packets:
        if p.haslayer(IP) and p.haslayer(TCP):
            if p[TCP].flags == "S" and p[TCP].window == 1024:
                scan_syns += 1
            if p.haslayer(Raw):
                key = (p[IP].src, int(p[TCP].sport), p[IP].dst, int(p[TCP].dport))
                payloads[key] = payloads.get(key, b"") + bytes(p[Raw].load)
        if p.haslayer(DNS):
            if p[DNS].qr == 0:
                dns_queries += 1
            else:
                dns_responses += 1

    if scan_syns != 150:
        fail(f"expected 150 scan SYNs, got {scan_syns}")
    if dns_queries != 60 or dns_responses != 60:
        fail(f"expected 60 DNS queries/responses, got {dns_queries}/{dns_responses}")

    requests = []
    responses = []
    for key, data in payloads.items():
        first = data.split(b"\r\n", 1)[0]
        if first.startswith((b"GET ", b"POST ", b"HEAD ")):
            requests.append((key, data))
        elif first.startswith(b"HTTP/1.1 "):
            responses.append((key, data))
    if len(requests) != 200:
        fail(f"expected 200 HTTP requests in pcap, got {len(requests)}")
    if len(responses) != 200:
        fail(f"expected 200 HTTP responses in pcap, got {len(responses)}")

    response_by_key = {k: v for k, v in responses}
    for key, req in requests:
        parsed = parse_http(req)
        if not parsed:
            fail(f"malformed HTTP request for {key}")
        line, headers, body = parsed
        if "content-length" in headers and int(headers["content-length"]) != len(body):
            fail(f"request body length mismatch for {key}: {headers['content-length']} != {len(body)}")
        rev = (key[2], key[3], key[0], key[1])
        if rev not in response_by_key:
            fail(f"missing HTTP response for {key}")
        rline, rheaders, rbody = parse_http(response_by_key[rev])
        if rline.split(" ")[1] not in {"200", "201", "204", "302", "304", "400", "401", "403", "404", "429", "500"}:
            fail(f"bad status line for {key}: {rline}")
        if key[0] == "10.20.30.10" and False:
            pass
        if "content-length" in rheaders:
            expected = int(rheaders["content-length"])
            if line.startswith("HEAD "):
                if len(rbody) != 0:
                    fail("HEAD response unexpectedly contains a body")
            elif expected != len(rbody):
                fail(f"response body length mismatch for {key}: {expected} != {len(rbody)}")

    # Two request methods must be present; GET/POST/HEAD only.
    methods = Counter(r[1].split(b" ", 1)[0].decode() for r in requests)
    if methods.get("GET", 0) < 50 or methods.get("POST", 0) < 20:
        fail(f"unrealistic method mix: {methods}")

    # ---- Zeek TSV ----
    def read_zeek(path: Path) -> tuple[list[str], list[list[str]]]:
        text = path.read_text(encoding="utf-8").splitlines()
        fields = types = None
        rows = []
        for line in text:
            if line.startswith("#fields\t"):
                fields = line.split("\t")[1:]
            elif line.startswith("#types\t"):
                types = line.split("\t")[1:]
            elif line and not line.startswith("#"):
                rows.append(line.split("\t"))
        if not fields or not types:
            fail(f"missing Zeek header: {path}")
        if len(fields) != len(types):
            fail(f"field/type count mismatch in {path}")
        for i, row in enumerate(rows, 1):
            if len(row) != len(fields):
                fail(f"{path.name} row {i} has {len(row)} columns, expected {len(fields)}")
        return fields, rows

    http_fields, http_rows = read_zeek(root / "zeek" / "http.log")
    conn_fields, conn_rows = read_zeek(root / "zeek" / "conn.log")
    dns_fields, dns_rows = read_zeek(root / "zeek" / "dns.log")
    if len(http_rows) != 200:
        fail(f"zeek http.log has {len(http_rows)} rows")
    if len(dns_rows) != 60:
        fail(f"zeek dns.log has {len(dns_rows)} rows")
    if len(conn_rows) != 410:
        fail(f"zeek conn.log has {len(conn_rows)} rows")
    http_uid_idx = http_fields.index("uid")
    http_uids = {r[http_uid_idx] for r in http_rows}
    if len(http_uids) != 200:
        fail("zeek http.log uid values are not unique")
    conn_uid_idx = conn_fields.index("uid")
    conn_uids = {r[conn_uid_idx] for r in conn_rows}
    if not http_uids <= conn_uids:
        fail("http.log uid missing from conn.log")

    # ---- EVE JSON ----
    events = []
    with (root / "suricata" / "eve.json").open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    event_types = Counter(e["event_type"] for e in events)
    if event_types["http"] != 200:
        fail(f"eve http events: {event_types['http']}")
    if event_types["flow"] < 400:
        fail(f"eve flow events: {event_types['flow']}")
    if event_types["dns"] != 120:
        fail(f"eve dns events: {event_types['dns']}")
    if event_types["alert"] != 75:
        fail(f"eve alert events: {event_types['alert']}")
    http_flow_ids = {e["flow_id"] for e in events if e["event_type"] == "http"}
    flow_ids = {e["flow_id"] for e in events if e["event_type"] == "flow"}
    if not http_flow_ids <= flow_ids:
        fail("http flow_id missing from flow events")
    if len(http_flow_ids) != 200:
        fail("http flow_id values are not unique")
    for e in events:
        if e["event_type"] in {"alert", "http", "dns"}:
            if "community_id" not in e or not e["community_id"].startswith("1:"):
                fail("missing/invalid community_id")
    for e in events:
        if e["event_type"] == "alert":
            if e["alert"]["signature_id"] not in range(1000001, 1000044):
                fail(f"unexpected sid {e['alert']['signature_id']}")

    # ---- labels ----
    http_labels = [json.loads(x) for x in (root / "labels" / "http_labels.jsonl").read_text(encoding="utf-8").splitlines() if x]
    dns_labels = [json.loads(x) for x in (root / "labels" / "dns_labels.jsonl").read_text(encoding="utf-8").splitlines() if x]
    if len(http_labels) != 200 or len(dns_labels) != 60:
        fail("label row counts are wrong")
    if len({x["http_id"] for x in http_labels}) != 200:
        fail("http_id values are not unique")
    if len({x["flow_key"] for x in http_labels}) != 200:
        fail("flow_key values are not unique")
    scenarios = Counter(x["scenario"] for x in http_labels)
    expected = {"benign": 80, "port_scan": 20, "brute_force": 30,
                "sql_injection": 25, "xss": 20, "abnormal_outbound": 25}
    if dict(scenarios) != expected:
        fail(f"scenario counts: {dict(scenarios)}")
    label_uid = {x["zeek_uid"] for x in http_labels}
    if label_uid != http_uids:
        fail("label uid set does not match zeek http.log")
    label_flow = {x["suricata_flow_id"] for x in http_labels}
    if label_flow != http_flow_ids:
        fail("label flow_id set does not match eve http events")

    # ---- manifest checksums ----
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    for f in manifest["files"]:
        p = root / f["path"]
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        if digest != f["sha256"] or p.stat().st_size != f["bytes"]:
            fail(f"manifest mismatch for {f['path']}")

    print("PASS")
    print(f"packets={len(packets)} pcap_bytes={pcap_path.stat().st_size}")
    print(f"http_requests={len(requests)} responses={len(responses)} methods={dict(methods)}")
    print(f"dns={dns_queries} scan_syns={scan_syns} conn_rows={len(conn_rows)}")
    print(f"eve_events={len(events)} types={dict(event_types)} alerts={event_types['alert']}")
    print(f"http_labels={len(http_labels)} dns_labels={len(dns_labels)} scenarios={dict(scenarios)}")


if __name__ == "__main__":
    main()
