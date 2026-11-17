from __future__ import annotations

import json
from pathlib import Path

root = Path(__file__).resolve().parents[1]
report = json.loads((root / "docs" / "evidence" / "phase1" / "suricata_report.json").read_text(encoding="utf-8"))
rows = report["mixed"]["alerts"]
lines = [
    "| # | timestamp | src | dst | proto | SID | signature | EVE action | flow_id |",
    "|---:|---|---|---|---:|---:|---|---|---|",
]
for index, item in enumerate(rows, start=1):
    lines.append(
        "| {index} | {ts} | {src}:{sp} | {dst}:{dp} | {proto} | {sid} | {sig} | {action} | {flow} |".format(
            index=index,
            ts=item.get("timestamp"),
            src=item.get("src_ip"),
            sp=item.get("src_port"),
            dst=item.get("dest_ip"),
            dp=item.get("dest_port"),
            proto=item.get("proto"),
            sid=item.get("signature_id"),
            sig=item.get("signature"),
            action=item.get("action"),
            flow=item.get("flow_id"),
        )
    )
(root / "docs" / "evidence" / "phase1" / "suricata_alerts.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
