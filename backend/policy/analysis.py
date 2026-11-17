"""Queue low-confidence events for LLM review.

The queue is the only bridge between native engine detections and the LLM.  It
does not create a policy and does not execute anything; a later LLM verdict is
stored for the policy centre to consider.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from backend.models.analysis import AnalysisRequest
from backend.models.security_event import SecurityEvent


def _analysis_payload(event: SecurityEvent) -> dict[str, Any]:
    normalized = event.normalized_data or {}
    return {
        "event_id": event.event_id,
        "source": event.source,
        "event_type": event.event_type,
        "label": event.label,
        "attack_type": event.attack_type,
        "severity": event.severity,
        # The engine's own action/verdict is part of the evidence: an analyst
        # needs to know whether the engine already enforced something.
        "action": event.action,
        "verdict": event.verdict,
        "confidence": event.confidence,
        "event_confidence": (
            event.event_confidence if event.event_confidence is not None else event.confidence
        ),
        "src_ip": event.src_ip,
        "src_port": event.src_port,
        "dst_ip": event.dst_ip,
        "dst_port": event.dst_port,
        "protocol": event.protocol,
        "flow_id": event.flow_id,
        "suricata_flow_id": event.suricata_flow_id,
        "zeek_uid": event.zeek_uid,
        "coraza_transaction_id": event.coraza_transaction_id,
        "raw_ref": event.raw_ref,
        "engine_assessment": normalized.get("assessment"),
        "native_evidence": normalized,
    }


def queue_pending_analysis(db, limit: int = 100) -> int:
    """Create idempotent queue rows for ``llm_review`` events.

    Returns the number of events newly marked as queued.  Existing requests are
    not duplicated (``event_id`` is unique).
    """

    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(
                SecurityEvent.decision_route == "llm_review",
                or_(
                    SecurityEvent.analysis_status.is_(None),
                    SecurityEvent.analysis_status == "not_required",
                ),
            )
            .order_by(SecurityEvent.event_time.asc())
            .limit(max(1, min(limit, 500)))
        ).all()
    )
    queued = 0
    for event in events:
        payload = _analysis_payload(event)
        statement = (
            pg_insert(AnalysisRequest.__table__)
            .values(
                analysis_id=uuid.uuid4(),
                event_id=event.event_id,
                source=event.source,
                confidence=event.confidence,
                event_confidence=(
                    event.event_confidence
                    if event.event_confidence is not None
                    else event.confidence
                ),
                status="queued",
                reason=(
                    f"{event.source} {event.event_type} confidence "
                    f"{event.confidence if event.confidence is not None else 'unknown'}"
                ),
                request_payload=payload,
            )
            .on_conflict_do_nothing(index_elements=["event_id"])
        )
        db.execute(statement)
        event.analysis_status = "queued"
        queued += 1
    if events:
        db.flush()
    return queued
