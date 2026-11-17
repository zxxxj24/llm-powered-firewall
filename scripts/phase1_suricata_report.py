#!/usr/bin/env python3
"""Summarize Phase-1 offline Suricata EVE output with label attribution."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence" / "phase1"
RULES = ROOT / "configs" / "suricata" / "local.rules"
HTTP_LABELS = ROOT / ".staging_dataset" / "labels" / "http_labels.jsonl"


def read_jsonl(path: Path) -> list[dict]:
    rows = []
    if not path.is_file():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def read_rules() -> list[dict]:
    rules = []
    if not RULES.is_file():
        return rules
    for line in RULES.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        sid = re.search(r"\bsid:(\d+)", text)
        msg = re.search(r'msg:"([^"]*)"', text)
        action = text.split()[0] if text.split() else "?"
        rules.append(
            {
                "sid": sid.group(1) if sid else None,
                "msg": msg.group(1) if msg else None,
                "action": action,
            }
        )
    return rules


def parse_ts(value: str | None):
    if not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    try:
        return __import__("datetime").datetime.fromisoformat(text)
    except ValueError:
        return None


def flow_key(item: dict) -> tuple:
    return (
        str(item.get("src_ip")),
        int(item.get("src_port") or 0),
        str(item.get("dest_ip")),
        int(item.get("dest_port") or 0),
    )


def summarize(eve_path: Path, labels_path: Path | None) -> dict:
    events = read_jsonl(eve_path)
    event_types = Counter(item.get("event_type") for item in events)
    alerts = []
    for item in events:
        if item.get("event_type") != "alert":
            continue
        alert = item.get("alert") or {}
        http = item.get("http") or {}
        alerts.append(
            {
                "timestamp": item.get("timestamp"),
                "flow_id": item.get("flow_id"),
                "pcap_cnt": item.get("pcap_cnt"),
                "src_ip": item.get("src_ip"),
                "src_port": item.get("src_port"),
                "dest_ip": item.get("dest_ip"),
                "dest_port": item.get("dest_port"),
                "proto": item.get("proto"),
                "in_iface": item.get("in_iface"),
                "signature": alert.get("signature"),
                "signature_id": alert.get("signature_id"),
                "action": alert.get("action"),
                "severity": alert.get("severity"),
                "category": alert.get("category"),
                "http_url": http.get("url"),
                "http_hostname": http.get("hostname"),
                "flow": item.get("flow"),
            }
        )

    labels = []
    if labels_path and labels_path.is_file():
        labels = read_jsonl(labels_path)
    labels_by_key: dict[tuple, list[dict]] = {}
    for item in labels:
        labels_by_key.setdefault(
            (
                str(item.get("src_ip")),
                int(item.get("src_port") or 0),
                str(item.get("dst_ip")),
                int(item.get("dst_port") or 0),
            ),
            [],
        ).append(item)

    matched: list[dict] = []
    false_positive_alerts: list[dict] = []
    attack_alerts: list[dict] = []
    unlabeled_alerts: list[dict] = []
    for alert in alerts:
        candidates = labels_by_key.get(flow_key(alert), [])
        alert_time = parse_ts(alert.get("timestamp"))
        best = None
        best_delta = None
        for label in candidates:
            label_time = parse_ts(label.get("http_ts") or label.get("ts"))
            if alert_time is None or label_time is None:
                continue
            delta = abs((alert_time - label_time).total_seconds())
            if delta > 10:
                continue
            if best is None or delta < (best_delta or 1e9):
                best = label
                best_delta = delta
        enriched = dict(alert)
        if best is not None:
            enriched["label_http_id"] = best.get("http_id")
            enriched["label_scenario"] = best.get("scenario")
            enriched["label_attack_type"] = best.get("attack_type")
            enriched["label_verdict"] = best.get("label")
            enriched["label_time_delta_s"] = round(best_delta or 0, 3)
            matched.append(enriched)
            if best.get("label") == "benign":
                false_positive_alerts.append(enriched)
            else:
                attack_alerts.append(enriched)
        else:
            unlabeled_alerts.append(enriched)

    alert_keys = {flow_key(item) for item in alerts}
    benign_labels = [item for item in labels if item.get("label") == "benign"]
    attack_labels = [item for item in labels if item.get("label") != "benign"]
    benign_flows_without_alert = sum(
        1
        for item in benign_labels
        if (
            str(item.get("src_ip")),
            int(item.get("src_port") or 0),
            str(item.get("dst_ip")),
            int(item.get("dst_port") or 0),
        )
        not in alert_keys
    )
    attack_labels_without_alert = sum(
        1
        for item in attack_labels
        if (
            str(item.get("src_ip")),
            int(item.get("src_port") or 0),
            str(item.get("dst_ip")),
            int(item.get("dst_port") or 0),
        )
        not in alert_keys
    )

    return {
        "eve": str(eve_path.relative_to(ROOT)),
        "event_types": dict(event_types),
        "alert_count": len(alerts),
        "alerts": alerts,
        "alert_by_sid": [
            {"signature_id": sid, "signature": signature, "count": count}
            for (sid, signature), count in Counter(
                (item["signature_id"], item["signature"]) for item in alerts
            ).items()
        ],
        "alert_by_action": dict(Counter(item["action"] for item in alerts)),
        "labeled_http_flows": len(labels),
        "labeled_benign_flows": len(benign_labels),
        "labeled_attack_flows": len(attack_labels),
        "matched_alerts": len(matched),
        "alerts_on_labeled_benign_flows": len(false_positive_alerts),
        "false_positive_alerts": false_positive_alerts,
        "alerts_on_labeled_attack_flows": len(attack_alerts),
        "unlabeled_alerts": len(unlabeled_alerts),
        "unlabeled_alert_details": unlabeled_alerts,
        "benign_flows_without_alert": benign_flows_without_alert,
        "attack_labels_without_alert": attack_labels_without_alert,
    }


def main() -> int:
    EVID.mkdir(parents=True, exist_ok=True)
    rules = read_rules()
    hit_sids = set()
    for eve in (
        EVID / "suricata" / "mixed" / "eve.json",
        EVID / "suricata" / "tls" / "eve.json",
    ):
        for row in read_jsonl(eve):
            if row.get("event_type") == "alert":
                hit_sids.add(str((row.get("alert") or {}).get("signature_id")))

    versions = {}
    compose_report = EVID / "compose_engines_report.json"
    if compose_report.is_file():
        for item in json.loads(compose_report.read_text(encoding="utf-8")).get("results", []):
            if item.get("engine") == "suricata":
                versions[item["label"]] = item.get("engine_version")
    payload = {
        "engine_version_by_pcap": versions,
        "rules_file": str(RULES.relative_to(ROOT)),
        "rules_total": len(rules),
        "rules": rules,
        "rules_hit": sorted(hit_sids),
        "rules_never_hit": [rule["sid"] for rule in rules if rule["sid"] not in hit_sids],
        "mixed": summarize(
            EVID / "suricata" / "mixed" / "eve.json",
            HTTP_LABELS,
        ),
        "tls": summarize(
            EVID / "suricata" / "tls" / "eve.json",
            None,
        ),
    }
    (EVID / "suricata_report.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "mixed_alerts": payload["mixed"]["alert_count"],
                "tls_alerts": payload["tls"]["alert_count"],
                "false_positive_alerts": payload["mixed"]["alerts_on_labeled_benign_flows"],
                "rules_hit": len(payload["rules_hit"]),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
