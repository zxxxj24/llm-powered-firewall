"""The evaluator's scoring must be testable without a model."""

from __future__ import annotations

import json

from tools.llm_eval import build_payload, classify, load_labels, metrics, render, run

LABELS_PATH = __import__("pathlib").Path("D:/Code_WorkSpace/llm-powered-firewall/.staging_dataset/labels/http_labels.jsonl")

CASES = [
    {"http_id": "H1", "label": "malicious", "attack_type": "sql_injection"},
    {"http_id": "H2", "label": "malicious", "attack_type": "xss"},
    {"http_id": "H3", "label": "benign", "attack_type": "none"},
    {"http_id": "H4", "label": "benign", "attack_type": "none"},
]


class _Client:
    model = "fake-model"
    prompt_version = "policy-v1"

    def __init__(self, verdicts):
        self.verdicts = iter(verdicts)

    def analyze(self, payload):
        value = next(self.verdicts)
        return {"verdict": value, "confidence": 0.9, "latency_ms": 100, "usage": {"total_tokens": 50}}


def test_payload_does_not_leak_the_label() -> None:
    row = {
        "http_id": "HTTP-0001",
        "method": "GET",
        "host": "shop.example.com",
        "uri": "/healthz",
        "status": 200,
        "user_agent": "kube-probe",
        "src_ip": "10.20.30.10",
        "dst_ip": "203.0.113.80",
        "dst_port": 80,
        "label": "malicious",
        "scenario": "sql_injection",
        "attack_type": "sql_injection",
    }
    payload = build_payload(row)
    for leaked in ("label", "scenario", "attack_type"):
        assert leaked not in payload
    assert payload["uri"] == "/healthz"


def test_classify_maps_uncertain_separately() -> None:
    assert classify({"verdict": "malicious"}) == "malicious"
    assert classify({"verdict": "benign"}) == "benign"
    assert classify({"verdict": "suspicious"}) == "uncertain"
    assert classify({"verdict": "unknown"}) == "uncertain"


def test_metrics_counts_confusion_and_penalises_uncertain() -> None:
    pairs = [
        {"truth": "malicious", "predicted": "malicious"},
        {"truth": "malicious", "predicted": "uncertain"},
        {"truth": "benign", "predicted": "malicious"},
        {"truth": "benign", "predicted": "benign"},
    ]
    m = metrics(pairs)
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (1, 1, 1, 1)
    assert m["uncertain_malicious"] == 1
    assert m["precision"] == 0.5
    assert m["recall"] == 0.5
    assert m["f1"] == 0.5


def test_run_reports_per_attack_recall_and_false_blocks() -> None:
    client = _Client(["malicious", "suspicious", "malicious", "benign"])
    result = run(CASES, client)

    o = result["overall"]
    assert o["n"] == 4
    assert o["tp"] == 1 and o["fn"] == 1
    assert o["fp"] == 1 and o["tn"] == 1
    assert result["by_attack_type"]["xss"]["recall"] == 0.0
    assert [item["http_id"] for item in result["false_blocks"]] == ["H3"]
    assert result["latency_ms"]["p50"] == 100
    assert result["tokens"]["total"] == 200


def test_render_states_the_boundaries() -> None:
    markdown = render(
        {
            "generated_at": "2026-11-17T00:00:00+00:00",
            "model_requested": "fake-model",
            "prompt_version": "policy-v1",
            "errors": 0,
            "overall": {
                "n": 4, "tp": 1, "fp": 1, "fn": 1, "tn": 1,
                "uncertain_malicious": 0, "uncertain_benign": 0,
                "precision": 0.5, "recall": 0.5, "f1": 0.5, "accuracy": 0.5,
            },
            "by_attack_type": {"sql_injection": {"n": 1, "blocked": 1, "recall": 1.0}},
            "false_blocks": [],
        }
    )
    assert "合成数据集" in markdown
    assert "不是生产链路准确率" in markdown


def test_real_label_file_is_loadable() -> None:
    if not LABELS_PATH.exists():
        import pytest

        pytest.skip("staging dataset not present")
    rows = load_labels(LABELS_PATH)
    assert len(rows) == 200
    assert {row["label"] for row in rows} == {"benign", "malicious"}
    assert json.dumps(build_payload(rows[0]))
