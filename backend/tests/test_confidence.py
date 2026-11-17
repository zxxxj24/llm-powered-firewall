from __future__ import annotations

from backend.policy.confidence import (
    classify_coraza,
    classify_suricata,
    classify_telemetry,
    classify_zeek_behavior,
    route_for,
)


def test_route_thresholds() -> None:
    assert route_for(0.95) == "auto_block"
    assert route_for(0.60) == "llm_review"
    assert route_for(0.05) == "record"


def test_suricata_high_confidence_only_with_native_drop() -> None:
    dropped = classify_suricata(9000102, "PHASE2 SQLi UNION SELECT", "blocked")
    assert dropped.auto_block
    assert dropped.confidence >= 0.90

    alert_only = classify_suricata(9000102, "PHASE2 SQLi UNION SELECT", "allowed")
    assert alert_only.route == "llm_review"
    assert "alert-only" in alert_only.reason


def test_suricata_enforcement_primitive_is_not_requeued() -> None:
    decision = classify_suricata(9000301, "PHASE3 dynamic blocked source", "blocked")
    assert decision.route == "record"
    assert decision.confidence == 1.0


def test_suricata_scan_requires_review() -> None:
    decision = classify_suricata(9000101, "PHASE2 TCP SYN scan", "allowed")
    assert decision.route == "llm_review"
    assert decision.confidence < 0.90


def test_coraza_requires_a_concrete_rule() -> None:
    concrete = classify_coraza(["942100", "949110"], True)
    assert concrete.auto_block

    aggregate_only = classify_coraza(["949110"], True)
    assert aggregate_only.route == "llm_review"

    logged_only = classify_coraza(["942100"], False)
    assert logged_only.route == "llm_review"


def test_zeek_behavior_and_telemetry_are_distinct() -> None:
    scan = classify_zeek_behavior("port_scan", {"unique_ports": 20, "threshold": 20})
    assert scan.auto_block

    dns = classify_zeek_behavior("dns_anomaly", {})
    assert dns.route == "llm_review"

    telemetry = classify_telemetry("zeek")
    assert telemetry.route == "record"
