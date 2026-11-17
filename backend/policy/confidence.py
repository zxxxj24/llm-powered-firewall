"""Platform confidence and routing for native engine detections.

This module deliberately does not use Suricata priority, Zeek notice type or
the Coraza anomaly score as a single confidence value.  Those are engine-native
signals; the platform confidence combines rule identity with the engine's own
evidence (native drop/interruption, concrete CRS rule IDs, or a bounded
behavioural threshold).

The mapping is intentionally small.  It is configuration-as-code, not a second
rule set: the engines still own detection.
"""

from __future__ import annotations

from dataclasses import dataclass

AUTO_BLOCK_THRESHOLD = 0.90
LLM_REVIEW_THRESHOLD = 0.50

# Verified in the isolated lab: these signatures are specific enough to drop
# directly.  They are the only Phase-2 rules promoted to IPS drop.
SURICATA_HIGH_CONFIDENCE = {
    "9000102",  # SQLi UNION SELECT
    "9000104",  # SQLi DROP TABLE
    "9000105",  # XSS script tag
    "9000106",  # XSS event handler
    "9000108",  # sensitive /etc/passwd
}

# Not yet verified / context-dependent: keep alert-only and route to review.
SURICATA_REVIEW = {
    "9000101",  # TCP SYN scan threshold
    "9000103",  # WAITFOR DELAY (rule not hit in the current corpus)
    "9000107",  # path traversal (rule not hit in the current corpus)
    "9000109",  # SSI command injection (rule not hit in the current corpus)
    "9000110",  # shell metacharacter (rule not hit in the current corpus)
}

NATIVE_DROP_ACTIONS = {"blocked", "block", "drop", "dropped"}

# These SIDs are enforcement primitives, not detections.  Feeding them back into
# the LLM queue would create a policy -> drop -> alert -> policy loop.
ENFORCEMENT_SIDS = {"9000301", "9000302"}


@dataclass(frozen=True)
class ConfidenceDecision:
    confidence: float
    route: str
    reason: str

    @property
    def auto_block(self) -> bool:
        return self.route == "auto_block"


def route_for(confidence: float) -> str:
    if confidence >= AUTO_BLOCK_THRESHOLD:
        return "auto_block"
    if confidence >= LLM_REVIEW_THRESHOLD:
        return "llm_review"
    return "record"


def classify_suricata(signature_id: object, signature: str, action: object) -> ConfidenceDecision:
    sid = str(signature_id or "")
    native_action = str(action or "").strip().lower()
    native_drop = native_action in NATIVE_DROP_ACTIONS
    if sid in ENFORCEMENT_SIDS:
        return ConfidenceDecision(
            1.0,
            "record",
            f"suricata SID {sid} is an enforcement primitive, not a new detection",
        )
    if sid in SURICATA_HIGH_CONFIDENCE:
        if native_drop:
            return ConfidenceDecision(
                0.95,
                "auto_block",
                f"suricata SID {sid} high-confidence signature with native drop",
            )
        return ConfidenceDecision(
            0.85,
            "llm_review",
            f"suricata SID {sid} is high-confidence but the rule is alert-only",
        )
    if sid in SURICATA_REVIEW:
        confidence = 0.60 if sid == "9000101" else 0.80
        return ConfidenceDecision(
            confidence,
            "llm_review",
            f"suricata SID {sid} requires context before a block",
        )
    if native_drop:
        return ConfidenceDecision(0.80, "llm_review", "unknown signature with native drop")
    return ConfidenceDecision(0.55, "llm_review", "unclassified native engine alert")


def classify_coraza(rule_ids: list[str], interrupted: bool) -> ConfidenceDecision:
    concrete = [rule_id for rule_id in rule_ids if not str(rule_id).startswith("949")]
    if interrupted and concrete:
        return ConfidenceDecision(
            0.95,
            "auto_block",
            f"coraza CRS rule(s) {','.join(sorted(set(concrete)))} blocked the request",
        )
    if interrupted:
        return ConfidenceDecision(
            0.80,
            "llm_review",
            "coraza blocked only by the aggregate anomaly rule; no concrete rule",
        )
    if rule_ids:
        return ConfidenceDecision(
            0.70,
            "llm_review",
            "coraza matched a rule but did not interrupt the request",
        )
    return ConfidenceDecision(0.05, "record", "coraza request had no rule match")


def classify_zeek_behavior(kind: str, details: dict | None = None) -> ConfidenceDecision:
    details = details or {}
    if kind == "port_scan":
        unique = int(details.get("unique_ports") or 0)
        threshold = int(details.get("threshold") or 20)
        if unique >= threshold:
            return ConfidenceDecision(
                0.90,
                "auto_block",
                f"zeek port_scan {unique} unique ports >= {threshold}",
            )
        return ConfidenceDecision(0.60, "llm_review", "zeek port_scan below block threshold")
    if kind == "dns_anomaly":
        return ConfidenceDecision(
            0.70,
            "llm_review",
            "zeek DNS anomaly needs context before a block",
        )
    return ConfidenceDecision(0.55, "llm_review", f"zeek behaviour {kind} needs review")


def classify_telemetry(source: str) -> ConfidenceDecision:
    return ConfidenceDecision(0.05, "record", f"{source} protocol telemetry, not a verdict")


def classify_zeek_telemetry() -> ConfidenceDecision:
    return classify_telemetry("zeek")
