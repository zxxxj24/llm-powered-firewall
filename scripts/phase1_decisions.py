#!/usr/bin/env python3
"""Convert offline Suricata/Zeek observations into explicit decision proposals.

This is a decision-mapping exercise.  No executor, nftables rule, Suricata
dataset entry, or packet drop is performed by this script.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

os.environ.setdefault(
    "DATABASE_URL",
    "postgresql+psycopg://firewall:phase3-lab-password@127.0.0.1:5432/llm_firewall_phase1",
)
os.environ.setdefault("POLICY_WHITELIST", "127.0.0.0/8")

from backend.policy.service import is_whitelisted  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "docs" / "evidence" / "phase1"

HIGH_CONFIDENCE_SIDS = {
    "9000102": "SQL injection (UNION SELECT)",
    "9000103": "SQL injection (WAITFOR DELAY)",
    "9000104": "SQL injection (DROP TABLE)",
    "9000105": "XSS script tag",
    "9000106": "XSS event handler",
    "9000107": "path traversal",
    "9000108": "sensitive file access (/etc/passwd)",
    "9000109": "SSI command injection",
    "9000110": "shell metacharacter command injection",
}
REVIEW_SIDS = {
    "9000101": "TCP SYN scan; threshold rule, require context before blocking",
}


def decide(alert: dict) -> dict:
    sid = str(alert.get("signature_id"))
    src = str(alert.get("src_ip") or "")
    rule_action = str(alert.get("action") or "unknown")
    if is_whitelisted(src):
        decision = "PASS_WHITELIST"
        confidence = 1.0
        reason = "source is whitelisted; no block"
    elif sid in HIGH_CONFIDENCE_SIDS:
        decision = "DROP_CANDIDATE"
        confidence = 0.9
        reason = f"high-confidence existing rule: {HIGH_CONFIDENCE_SIDS[sid]}"
    elif sid in REVIEW_SIDS:
        decision = "REVIEW"
        confidence = 0.55
        reason = REVIEW_SIDS[sid]
    else:
        decision = "REVIEW"
        confidence = 0.4
        reason = "unclassified existing rule hit"
    return {
        "rule_signature": alert.get("signature"),
        "rule_sid": sid,
        "rule_action": rule_action,
        "src_ip": src,
        "src_port": alert.get("src_port"),
        "dst_ip": alert.get("dest_ip"),
        "dst_port": alert.get("dest_port"),
        "protocol": alert.get("proto"),
        "timestamp": alert.get("timestamp"),
        "flow_id": alert.get("flow_id"),
        "decision": decision,
        "confidence": confidence,
        "reason": reason,
        "proposed_policy": {
            "source": "suricata",
            "action": "block" if decision == "DROP_CANDIDATE" else "alert",
            "selector": {"src_ip": src, "direction": "both", "protocol": "any"},
            "ttl_seconds": 300,
            "evidence": {
                "flow_id": alert.get("flow_id"),
                "signature": alert.get("signature"),
                "signature_id": sid,
                "timestamp": alert.get("timestamp"),
            },
        },
        "executed": False,
    }


def main() -> int:
    report = json.loads((EVID / "suricata_report.json").read_text(encoding="utf-8"))
    mixed = report["mixed"]
    decisions = [decide(alert) for alert in mixed["alerts"]]
    counts = Counter(item["decision"] for item in decisions)
    payload = {
        "scope": "offline decision mapping only; no packet was dropped",
        "rule_hits": len(decisions),
        "decisions": decisions,
        "decision_counts": dict(counts),
        "normal_labeled_http_flows": mixed["labeled_benign_flows"],
        "normal_flows_without_alerts": mixed["benign_flows_without_alert"],
        "false_positive_alerts_on_labeled_benign": mixed["alerts_on_labeled_benign_flows"],
        "unlabeled_alerts": mixed["unlabeled_alerts"],
        "notes": [
            "Suricata EVE alert.action is 'allowed' because this is offline PCAP detection; it is not an inline verdict.",
            "DROP_CANDIDATE is a proposed policy decision, not an executed drop.",
            "Normal labeled flows map to PASS; unmatched flows are not automatically called attacks.",
        ],
    }
    (EVID / "suricata_decisions.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    lines = ["signature_id\tsignature\tsrc_ip\tdst_ip\tdecision\tconfidence\tflow_id"]
    for item in decisions:
        lines.append(
            "\t".join(
                [
                    item["rule_sid"],
                    item["rule_signature"] or "",
                    item["src_ip"],
                    str(item["dst_ip"]),
                    item["decision"],
                    str(item["confidence"]),
                    str(item["flow_id"]),
                ]
            )
        )
    (EVID / "suricata_decisions.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"decisions": len(decisions), "counts": dict(counts)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
