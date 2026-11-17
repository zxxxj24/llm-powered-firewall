#!/usr/bin/env python3
"""Evaluate the review model against the labelled synthetic dataset.

WHAT THIS MEASURES
    Given one HTTP request (method/host/uri/status/user-agent, no engine
    verdict), does the model classify it as malicious or benign?

    Positive class = `malicious`, because that is the only verdict that can
    produce a block. `suspicious` and `unknown` are counted as "did not block"
    and reported separately, so a cautious model is not silently scored as
    correct.

WHAT THIS DOES NOT MEASURE
    - the production path: these are requests, not `llm_review` events. Routing
      already filtered most of them before an LLM would ever see them;
    - real traffic: the dataset is synthetic and the attacks are generator-authored
      textbook payloads, so scores are optimistic by construction;
    - cost at scale: only per-call tokens and latency are reported.

Without a configured key nothing is called and nothing is measured.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.core.config import get_settings  # noqa: E402
from backend.llm.client import LLMClient, LLMError, LLMNotConfigured  # noqa: E402

EVID = REPO_ROOT / "docs" / "evidence" / "step4"


def default_labels_path() -> Path:
    """The labelled dataset is test data, not source, so it lives outside the repo."""
    override = os.environ.get("LLM_EVAL_LABELS")
    if override:
        return Path(override)
    return (
        REPO_ROOT.parent
        / "llm-powered-firewall_data"
        / "labels"
        / "http_labels.jsonl"
    )


def load_labels(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def build_payload(row: dict[str, Any]) -> dict[str, Any]:
    """Request-only view. Deliberately excludes `label`/`scenario`/`attack_type`."""
    return {
        "event_id": f"eval:{row['http_id']}",
        "source": "http",
        "event_type": "http_request",
        "method": row.get("method"),
        "host": row.get("host"),
        "uri": row.get("uri"),
        "status": row.get("status"),
        "user_agent": row.get("user_agent"),
        "referer": row.get("referer") or None,
        "request_body_len": row.get("request_body_len"),
        "response_body_len": row.get("response_body_len"),
        "src_ip": row.get("src_ip"),
        "dst_ip": row.get("dst_ip"),
        "dst_port": row.get("dst_port"),
    }


def classify(verdict: dict[str, Any]) -> str:
    value = verdict.get("verdict")
    if value == "malicious":
        return "malicious"
    if value in {"suspicious", "unknown"}:
        return "uncertain"
    return "benign"


def metrics(pairs: list[dict[str, Any]]) -> dict[str, Any]:
    """Binary metrics with `malicious` as the positive class."""
    tp = fp = fn = tn = 0
    uncertain_malicious = uncertain_benign = 0
    for item in pairs:
        truth = item["truth"]
        pred = item["predicted"]
        if pred == "uncertain":
            if truth == "malicious":
                uncertain_malicious += 1
                fn += 1
            else:
                uncertain_benign += 1
                tn += 1
            continue
        if truth == "malicious" and pred == "malicious":
            tp += 1
        elif truth != "malicious" and pred == "malicious":
            fp += 1
        elif truth == "malicious":
            fn += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and (precision + recall)
        else None
    )
    total = tp + fp + fn + tn
    # A block is not the only useful outcome: an event flagged as suspicious or
    # unknown goes to a human instead of being silently accepted.
    flagged_attacks = tp + uncertain_malicious
    silent_misses = fn - uncertain_malicious
    return {
        "n": total,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "uncertain_malicious": uncertain_malicious,
        "uncertain_benign": uncertain_benign,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4),
        "f1": round(f1, 4) if f1 is not None else None,
        "accuracy": round((tp + tn) / total, 4) if total else 0.0,
        "flagged_attacks": flagged_attacks,
        "flagged_rate": round(flagged_attacks / (tp + fn), 4) if tp + fn else 0.0,
        "silent_misses": silent_misses,
        "silent_miss_rate": round(silent_misses / (tp + fn), 4) if tp + fn else 0.0,
    }


def run(cases: list[dict[str, Any]], client, *, limit: int | None = None) -> dict[str, Any]:
    selected = cases[: limit or len(cases)]
    pairs: list[dict[str, Any]] = []
    latencies: list[int] = []
    tokens: list[int] = []
    errors = 0

    for row in selected:
        try:
            verdict = client.analyze(build_payload(row))
        except LLMError as exc:
            errors += 1
            print(f"error {row['http_id']}: {exc.code}", file=sys.stderr)
            continue
        except LLMNotConfigured:
            raise
        pairs.append(
            {
                "http_id": row["http_id"],
                "truth": row["label"],
                "attack_type": row.get("attack_type"),
                "predicted": classify(verdict),
                "verdict": verdict.get("verdict"),
                "confidence": verdict.get("confidence"),
            }
        )
        if isinstance(verdict.get("latency_ms"), int):
            latencies.append(verdict["latency_ms"])
        total_tokens = (verdict.get("usage") or {}).get("total_tokens")
        if isinstance(total_tokens, int):
            tokens.append(total_tokens)

    overall = metrics(pairs)
    by_type: dict[str, Any] = {}
    for attack in sorted({p["attack_type"] for p in pairs if p["truth"] == "malicious"}):
        subset = [p for p in pairs if p["truth"] == "malicious" and p["attack_type"] == attack]
        hit = sum(1 for p in subset if p["predicted"] == "malicious")
        by_type[attack] = {
            "n": len(subset),
            "blocked": hit,
            "recall": round(hit / len(subset), 4) if subset else 0.0,
        }

    benign = [p for p in pairs if p["truth"] != "malicious"]
    false_blocks = [p for p in benign if p["predicted"] == "malicious"]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model_requested": getattr(client, "model", "unknown"),
        "prompt_version": getattr(client, "prompt_version", "unknown"),
        "errors": errors,
        "overall": overall,
        "by_attack_type": by_type,
        "false_blocks": false_blocks,
        "latency_ms": {
            "p50": int(statistics.median(latencies)) if latencies else None,
            "max": max(latencies) if latencies else None,
        },
        "tokens": {
            "total": sum(tokens) if tokens else None,
            "mean": round(sum(tokens) / len(tokens), 1) if tokens else None,
        },
        "cases": pairs,
    }


def _fmt(value: Any) -> str:
    return "未定义" if value is None else str(value)


def render(result: dict[str, Any]) -> str:
    o = result["overall"]
    lines = [
        "# LLM 评测结果（合成 HTTP 请求）",
        "",
        f"- 生成时间：{result['generated_at']}",
        f"- 请求模型：`{result['model_requested']}`，提示词 `{result['prompt_version']}`",
        f"- 样本：{o['n']}（错误 {result['errors']}）",
        "",
        "| 指标 | 值 |",
        "|---|---|",
        f"| precision | {_fmt(o['precision'])} |",
        f"| recall（真正阻断） | {o['recall']} |",
        f"| F1 | {_fmt(o['f1'])} |",
        f"| accuracy | {o['accuracy']} |",
        f"| TP / FP / FN / TN | {o['tp']} / {o['fp']} / {o['fn']} / {o['tn']} |",
        f"| 不确定（恶意/良性） | {o['uncertain_malicious']} / {o['uncertain_benign']} |",
        f"| **标记率**（malicious + 不确定） | {o['flagged_rate']}（{o['flagged_attacks']} 条） |",
        f"| **静默漏过**（判 benign 的攻击） | {o['silent_miss_rate']}（{o['silent_misses']} 条） |",
        "",
        "> `precision` 为「未定义」表示该轮没有任何 positive 预测，不是 0。",
        "",
        "## 按攻击类型的召回",
        "",
        "| 攻击类型 | 样本 | 判为 malicious | 召回 |",
        "|---|---:|---:|---:|",
    ]
    for attack, value in result["by_attack_type"].items():
        lines.append(f"| {attack} | {value['n']} | {value['blocked']} | {value['recall']} |")

    lines += ["", "## 误报（良性被判 malicious）", ""]
    if result["false_blocks"]:
        for item in result["false_blocks"]:
            lines.append(f"- {item['http_id']}（confidence {item['confidence']}）")
    else:
        lines.append("无")

    lines += [
        "",
        "## 边界",
        "",
        "这是**合成数据集上的请求分类**，不是生产链路准确率：",
        "",
        "- 样本由生成器构造，攻击载荷是教科书式的，分数偏乐观；",
        "- 输入只有请求字段，没有引擎签名——生产路径里 LLM 看到的是事件；",
        "- 未覆盖 DNS 层（另有 60 条 DNS 标签尚未接入）。",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate the review model on labelled requests")
    parser.add_argument("--limit", type=int, default=None, help="use only the first N labels")
    parser.add_argument("--labels", default=None, help="path to http_labels.jsonl")
    parser.add_argument("--dry-run", action="store_true", help="print payloads, call nothing")
    parser.add_argument("--out", default=None, help="output basename under docs/evidence/step4")
    args = parser.parse_args()

    labels_path = Path(args.labels) if args.labels else default_labels_path()
    if not labels_path.is_file():
        print(f"labels not found: {labels_path}")
        print("set --labels or LLM_EVAL_LABELS to the dataset's labels/http_labels.jsonl")
        print("nothing was called and nothing was measured")
        return 2

    cases = load_labels(labels_path)

    if args.dry_run:
        print(json.dumps([build_payload(row) for row in cases[:2]], ensure_ascii=False, indent=2))
        print(f"\n{len(cases)} labelled cases available; nothing was called")
        return 0

    settings = get_settings()
    try:
        client = LLMClient(settings)
        result = run(cases, client, limit=args.limit)
    except LLMNotConfigured as exc:
        print(f"skipped: no model configured ({exc})")
        print("nothing was called and nothing was measured")
        return 2

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    base = args.out or f"eval-{stamp}"
    EVID.mkdir(parents=True, exist_ok=True)
    (EVID / f"{base}.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    markdown = render(result)
    (EVID / f"{base}.md").write_text(markdown, encoding="utf-8")
    print(markdown)
    print(f"\nwritten: docs/evidence/step4/{base}.json / .md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
