#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Extract complete inbound HTTP requests from the dataset pcap.

Output (under <dataset>/coraza/):
  http_requests.jsonl   175 complete HTTP requests to 203.0.113.80
  expected_labels.jsonl 175 ground-truth labels keyed by http_id

This script performs TCP stream reassembly and HTTP request parsing. It does
not depend on the generator's in-memory objects, so it demonstrates how to
derive Coraza input from the pcap alone.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from scapy.all import IP, TCP, Raw, rdpcap
except ImportError:
    deps = Path(__file__).resolve().parent.parent / ".deps"
    sys.path.insert(0, str(deps))
    from scapy.all import IP, TCP, Raw, rdpcap

SERVER_IP = "203.0.113.80"
CST = timezone(timedelta(hours=8))


def iso_cst(ts: float) -> str:
    return datetime.fromtimestamp(ts, CST).isoformat(timespec="milliseconds")


def reassemble_tcp(packets: list[Any]) -> dict[tuple[str, int, str, int], tuple[bytes, float]]:
    """Return (request bytes, first payload timestamp) per TCP direction."""
    segments: dict[tuple[str, int, str, int], list[tuple[int, bytes, float]]] = defaultdict(list)
    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            continue
        key = (
            pkt[IP].src,
            int(pkt[TCP].sport),
            pkt[IP].dst,
            int(pkt[TCP].dport),
        )
        segments[key].append((int(pkt[TCP].seq), bytes(pkt[Raw].load), float(pkt.time)))

    streams: dict[tuple[str, int, str, int], tuple[bytes, float]] = {}
    for key, segs in segments.items():
        segs.sort(key=lambda x: x[0])
        base = segs[0][0]
        buf = bytearray()
        first_ts = segs[0][2]
        for seq, data, _ in segs:
            offset = (seq - base) & 0xFFFFFFFF
            if offset > len(buf):
                # Short capture gap; keep bytes aligned rather than silently
                # concatenating out of order.
                buf.extend(b"\x00" * (offset - len(buf)))
            end = offset + len(data)
            if end > len(buf):
                buf.extend(data[len(buf) - offset:])
        streams[key] = (bytes(buf), first_ts)
    return streams


def parse_http_request(raw: bytes) -> dict[str, Any] | None:
    if b"\r\n\r\n" not in raw:
        return None
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if not lines:
        return None
    try:
        request_line = lines[0].decode("latin-1")
        method, target, version = request_line.split(" ", 2)
    except ValueError:
        return None

    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if b":" not in line:
            continue
        name, value = line.split(b":", 1)
        headers.append((name.decode("latin-1").strip(), value.decode("latin-1").strip()))
    header_map = {k.lower(): v for k, v in headers}

    if header_map.get("transfer-encoding", "").lower() == "chunked":
        raise ValueError("chunked request bodies are not supported by this fixture")

    content_length = int(header_map.get("content-length", "0") or 0)
    if len(body) < content_length:
        raise ValueError(f"truncated body: got {len(body)}, need {content_length}")
    body = body[:content_length]

    try:
        body_text = body.decode("utf-8")
        body_b64 = None
    except UnicodeDecodeError:
        body_text = ""
        body_b64 = base64.b64encode(body).decode("ascii")

    return {
        "method": method,
        "target": target,
        "version": version,
        "headers": headers,
        "header_map": header_map,
        "body": body_text,
        "body_base64": body_b64,
        "content_length": content_length,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", nargs="?", default=".")
    args = parser.parse_args()
    root = Path(args.dataset).resolve()
    pcap_path = root / "pcap" / "http_mixed_200.pcap"
    labels_path = root / "labels" / "http_labels.jsonl"
    out_dir = root / "coraza"
    out_dir.mkdir(parents=True, exist_ok=True)

    labels = [json.loads(x) for x in labels_path.read_text(encoding="utf-8").splitlines() if x.strip()]
    labels_by_flow = {r["flow_key"]: r for r in labels}
    inbound_labels = [r for r in labels if r["dst_ip"] == SERVER_IP]
    if len(inbound_labels) != 175:
        raise SystemExit(f"expected 175 inbound labels, got {len(inbound_labels)}")

    packets = rdpcap(str(pcap_path))
    streams = reassemble_tcp(packets)
    requests: list[dict[str, Any]] = []
    seen_flows: set[str] = set()

    for key, (payload, first_ts) in streams.items():
        src_ip, src_port, dst_ip, dst_port = key
        if dst_ip != SERVER_IP:
            continue
        parsed = parse_http_request(payload)
        if not parsed:
            continue
        flow_key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}/tcp"
        label = labels_by_flow.get(flow_key)
        if not label:
            raise SystemExit(f"no label for extracted flow {flow_key}")
        if label["http_id"] in seen_flows:
            raise SystemExit(f"duplicate flow for {label['http_id']}")
        seen_flows.add(label["http_id"])

        request_id = parsed["header_map"].get("x-request-id", "").strip()
        if not request_id:
            request_id = "pcap-" + hashlib.sha1(payload).hexdigest()[:24]

        headers = {k: v for k, v in parsed["headers"]}
        raw_text = payload.decode("utf-8", errors="replace")
        requests.append({
            "http_id": label["http_id"],
            "request_id": request_id,
            "direction": "inbound",
            "protected_asset": True,
            "ts": iso_cst(first_ts),
            "flow_key": flow_key,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "method": parsed["method"],
            "target": parsed["target"],
            "version": parsed["version"],
            "host": parsed["header_map"].get("host", ""),
            "headers": headers,
            "content_type": parsed["header_map"].get("content-type", ""),
            "content_length": parsed["content_length"],
            "body": parsed["body"],
            "body_base64": parsed["body_base64"],
            "raw_request": raw_text,
        })

    if len(requests) != 175:
        raise SystemExit(f"expected 175 inbound HTTP requests, got {len(requests)}")
    if seen_flows != {r["http_id"] for r in inbound_labels}:
        raise SystemExit("extracted http_id set does not match inbound labels")

    order = {r["http_id"]: i for i, r in enumerate(inbound_labels)}
    requests.sort(key=lambda r: order[r["http_id"]])

    with (out_dir / "http_requests.jsonl").open("w", encoding="utf-8") as fh:
        for row in requests:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    by_id = {r["http_id"]: r for r in requests}
    with (out_dir / "expected_labels.jsonl").open("w", encoding="utf-8") as fh:
        for label in inbound_labels:
            req = by_id[label["http_id"]]
            row = {
                "http_id": label["http_id"],
                "request_id": req["request_id"],
                "flow_key": label["flow_key"],
                "scenario": label["scenario"],
                "label": label["label"],
                "attack_type": label["attack_type"],
                "attack_succeeded": label["attack_succeeded"],
                "severity": label["severity"],
                "note": label["note"],
            }
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    (out_dir / "README.md").write_text(
        "# Coraza 内联输入\n\n"
        "本目录包含从 `pcap/http_mixed_200.pcap` 重组出的 **175 条入站 HTTP 请求**，\n"
        "目标均为 `203.0.113.80`，用于 nginx + Coraza 内联检测。\n\n"
        "| 文件 | 用途 |\n"
        "| --- | --- |\n"
        "| `http_requests.jsonl` | 175 条完整请求，含 method、URI、headers、body、request_id |\n"
        "| `expected_labels.jsonl` | 175 条标准答案，仅用于评估，不要喂给 Coraza |\n"
        "| `extract_http.py` | 从 pcap 重新生成上述文件的脚本 |\n\n"
        "请求构成：80 条正常 + 20 条扫描 HTTP 探测 + 30 条暴力破解 + 25 条 SQL 注入 + 20 条 XSS。\n"
        "不包含：25 条异常外联、150 条 SYN 扫描、60 条 DNS。\n\n"
        "`http_requests.jsonl` 不含 `scenario` / `label` / `attack_type` 字段，避免标签泄漏。\n"
        "评估时用 `http_id` 关联 `expected_labels.jsonl`。\n",
        encoding="utf-8",
    )

    print(f"OK requests={len(requests)} labels={len(inbound_labels)} out={out_dir}")
    for row in requests[:3]:
        print(row["http_id"], row["method"], row["host"], row["target"][:80], row["content_length"])


if __name__ == "__main__":
    main()
