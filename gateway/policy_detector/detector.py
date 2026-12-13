#!/usr/bin/env python3
"""Zeek-driven behaviour detector for the Phase-3 policy centre.

Zeek is not an IPS and never returns a packet verdict.  This process consumes
real-time Zeek conn/dns records, applies bounded sliding-window heuristics,
creates a structured ``behavior_anomaly`` event. In legacy mode it can ask the
policy centre for an IP block or use the local Suricata dataset fallback on a
database failure. In Web modes it records observations only.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import signal
import sys
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sqlalchemy import update  # noqa: E402
from sqlalchemy.dialects.postgresql import insert as pg_insert  # noqa: E402

from backend.core.config import get_settings  # noqa: E402
from backend.db.session import SessionLocal  # noqa: E402
from backend.models.security_event import SecurityEvent  # noqa: E402
from backend.policy.analysis import queue_pending_analysis  # noqa: E402
from backend.policy.confidence import classify_zeek_behavior  # noqa: E402
from backend.policy.service import is_whitelisted, submit_policy  # noqa: E402
from backend.realtime.tailer import TailState, read_new_lines  # noqa: E402
from backend.schemas.policy import PolicyCreate, PolicySelector  # noqa: E402
from gateway.policy_executor.suricata import SuricataDatasetExecutor  # noqa: E402


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _load_config(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError("detector config must be a JSON object")
    return value


def _network_list(values: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    result = []
    for value in values:
        try:
            result.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    return result


class BehaviourDetector:
    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.firewall_mode = get_settings().firewall_mode
        self.log_dir = Path(config.get("zeek_log_dir", "/var/log/zeek/live"))
        self.state_file = Path(config.get("state_file", "/var/lib/phase3/detector-state.json"))
        self.status_file = Path(config.get("status_file", "/var/lib/phase3/detector-status.json"))
        self.audit_spool = Path(config.get("audit_spool", "/var/lib/phase3/detector-audit.jsonl"))
        self.ingress_interface = config.get("ingress_interface", "zeek0")
        self.local_networks = _network_list(config.get("local_networks", []))
        self.whitelist = list(config.get("whitelist", []))
        self.default_ttl = int(config.get("default_ttl_seconds", 300))
        self.cooldown = float(config.get("dedupe_cooldown_seconds", 60))
        self.scan_config = config.get("scan", {})
        self.dns_config = config.get("dns", {})
        self.dataset = SuricataDatasetExecutor(
            socket_path=config.get(
                "suricata_socket", "/var/run/suricata/suricata-command.socket"
            ),
            dataset=config.get("dataset", "phase3_blocked"),
            set_type=config.get("set_type", "ip"),
        )
        self.states = {
            "conn.log": TailState(path=str(self.log_dir / "conn.log")),
            "dns.log": TailState(path=str(self.log_dir / "dns.log")),
        }
        self.ports: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self.dns_events: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self.last_trigger: dict[str, float] = {}
        self.stats = {
            "conn_records": 0,
            "dns_records": 0,
            "anomalies": 0,
            "policies_created": 0,
            "analysis_queued": 0,
            "fallback_blocks": 0,
            "last_error": None,
            "updated_at": _now().isoformat(),
        }
        self._load_state()

    def _load_state(self) -> None:
        try:
            if self.state_file.is_file():
                stored = json.loads(self.state_file.read_text(encoding="utf-8"))
                for name, raw in (stored.get("sources") or {}).items():
                    if name in self.states and raw.get("path") == self.states[name].path:
                        self.states[name] = TailState.from_dict(raw)
        except (OSError, ValueError):
            pass

    def _save_state(self) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at": _now().isoformat(),
            "sources": {name: state.to_dict() for name, state in self.states.items()},
        }
        temp = self.state_file.with_suffix(".tmp")
        temp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(temp, self.state_file)

    def _save_status(self) -> None:
        self.status_file.parent.mkdir(parents=True, exist_ok=True)
        self.stats["updated_at"] = _now().isoformat()
        temp = self.status_file.with_suffix(".tmp")
        temp.write_text(json.dumps(self.stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(temp, self.status_file)

    def _is_local(self, value: str) -> bool:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(address in network for network in self.local_networks)

    def _direction(self, src: str) -> str:
        return "lan_to_wan" if self._is_local(src) else "wan_to_lan"

    def _whitelisted(self, src: str) -> bool:
        return is_whitelisted(src, self.whitelist)

    def _write_audit(self, record: dict[str, Any]) -> None:
        self.audit_spool.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_spool.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def _anomaly_event(
        self,
        *,
        kind: str,
        src: str,
        dst: str | None,
        dst_port: int | None,
        protocol: str,
        details: dict[str, Any],
        window_start: float,
    ) -> SecurityEvent:
        digest = hashlib.sha256(f"{kind}|{src}|{window_start:.3f}".encode("utf-8")).hexdigest()
        decision = classify_zeek_behavior(kind, details)
        return SecurityEvent(
            event_id=f"zeek:behavior:{digest[:32]}",
            event_time=_now(),
            source="zeek",
            event_type="behavior_anomaly",
            protocol=protocol.upper() or None,
            src_ip=src,
            src_port=None,
            dst_ip=dst,
            dst_port=dst_port,
            direction="outbound" if self._direction(src) == "lan_to_wan" else "inbound",
            severity=8,
            label="attack",
            attack_type=kind,
            action="alert",
            verdict="unknown",
            confidence=decision.confidence,
            decision_route=decision.route,
            analysis_status="not_required",
            collector="policy-detector",
            ingest_time=_now(),
            ingress_interface=self.ingress_interface,
            traffic_direction=self._direction(src),
            raw_data={"detector": "zeek-behaviour", "sampled_record": details.get("record")},
            normalized_data={
                "engine": "zeek",
                "assessment": "behaviour_threshold",
                "kind": kind,
                "details": details,
                "threshold_source": "policy-detector",
                "platform_confidence": decision.confidence,
                "decision_route": decision.route,
                "decision_reason": decision.reason,
            },
        )

    def trigger(
        self,
        *,
        kind: str,
        src: str,
        dst: str | None,
        dst_port: int | None,
        protocol: str,
        details: dict[str, Any],
        window_start: float,
    ) -> None:
        now = time.time()
        last = self.last_trigger.get(f"{kind}:{src}", 0.0)
        if now - last < self.cooldown:
            return
        self.last_trigger[f"{kind}:{src}"] = now
        event = self._anomaly_event(
            kind=kind,
            src=src,
            dst=dst,
            dst_port=dst_port,
            protocol=protocol,
            details=details,
            window_start=window_start,
        )
        ttl = self.default_ttl
        decision = classify_zeek_behavior(kind, details)
        observation_only = self.firewall_mode != "legacy"
        can_block = decision.auto_block and not observation_only
        try:
            with SessionLocal() as db:
                db.execute(
                    pg_insert(SecurityEvent.__table__)
                    .values([self._event_row(event)])
                    .on_conflict_do_nothing(index_elements=["event_id"])
                )
                db.flush()
                if can_block:
                    payload = PolicyCreate(
                        name=f"Zeek {kind} auto-block {src}"[:128],
                        action="block",
                        ttl_seconds=ttl,
                        priority=50,
                        reason=decision.reason,
                        selector=PolicySelector(src_ip=src, direction="both"),
                        confidence=decision.confidence,
                    )
                    # Behaviour policies above the auto-block threshold are
                    # authored by the policy centre itself, so intake goes all
                    # the way to `approved`; the executor still applies them and
                    # records the enforcement.
                    policy = submit_policy(
                        db,
                        payload,
                        source="zeek",
                        created_by="policy-detector",
                        evidence_event_id=event.event_id,
                        dedupe_key=f"zeek:{kind}:{src}",
                        extra_whitelist=self.whitelist,
                        auto_approve=True,
                    )
                    event.policy_id = policy.policy_id
                    db.execute(
                        update(SecurityEvent)
                        .where(SecurityEvent.event_id == event.event_id)
                        .values(policy_id=policy.policy_id)
                    )
                    created = policy.evidence_event_id == event.event_id
                    if created:
                        self.stats["policies_created"] += 1
                    mode = "policy-centre"
                    policy_id = str(policy.policy_id)
                    policy_state = policy.state
                elif observation_only:
                    mode = self.firewall_mode
                    policy_id = None
                    policy_state = "observed"
                else:
                    self.stats["analysis_queued"] += queue_pending_analysis(db)
                    mode = "analysis-queue"
                    policy_id = None
                    policy_state = "pending_review"

                self.stats["anomalies"] += 1
                db.commit()
                self._write_audit(
                    {
                        "ts": _now().isoformat(),
                        "event_id": event.event_id,
                        "policy_id": policy_id,
                        "kind": kind,
                        "src_ip": src,
                        "dedupe_key": f"zeek:{kind}:{src}",
                        "ttl_seconds": ttl,
                        "state": policy_state,
                        "confidence": decision.confidence,
                        "route": decision.route,
                        "mode": mode,
                    }
                )
        except Exception as exc:  # noqa: BLE001 - local fallback, only for auto-block
            self.stats["last_error"] = f"database policy path failed: {type(exc).__name__}: {exc}"
            if not can_block:
                self._write_audit(
                    {
                        "ts": _now().isoformat(),
                        "event_id": event.event_id,
                        "kind": kind,
                        "src_ip": src,
                        "confidence": decision.confidence,
                        "route": decision.route,
                        "state": (
                            "observation_write_failed" if observation_only else "analysis_queue_failed"
                        ),
                        "error": self.stats["last_error"],
                    }
                )
                return
            try:
                result = self.dataset.block(src, ttl)
                self.stats["fallback_blocks"] += 1
                self._write_audit(
                    {
                        "ts": _now().isoformat(),
                        "event_id": event.event_id,
                        "kind": kind,
                        "src_ip": src,
                        "ttl_seconds": ttl,
                        "confidence": decision.confidence,
                        "route": decision.route,
                        "state": "fallback_applied",
                        "suricata_dataset": result,
                    }
                )
            except Exception as dataset_exc:  # noqa: BLE001
                self.stats["last_error"] += (
                    f"; fallback dataset also failed: {type(dataset_exc).__name__}: {dataset_exc}"
                )

    @staticmethod
    def _event_row(event: SecurityEvent) -> dict[str, Any]:
        from backend.realtime.spool import event_to_row

        return event_to_row(event)

    def _handle_conn(self, record: dict[str, Any]) -> None:
        self.stats["conn_records"] += 1
        if not self.scan_config.get("enabled", True):
            return
        src = str(record.get("id.orig_h") or "")
        dst = str(record.get("id.resp_h") or "")
        if not src or not dst or self._whitelisted(src):
            return
        port = record.get("id.resp_p")
        try:
            port_int = int(port)
            ts = float(record.get("ts") or 0.0)
        except (TypeError, ValueError):
            return
        allowed_states = {str(item) for item in self.scan_config.get("states", ["S0", "REJ", "RSTO", "RSTR"])}
        if str(record.get("conn_state") or "") not in allowed_states:
            return
        window = float(self.scan_config.get("window_seconds", 10))
        threshold = int(self.scan_config.get("min_unique_ports", 20))
        entries = self.ports[src]
        entries.append((ts, port_int))
        while entries and entries[0][0] < ts - window:
            entries.popleft()
        unique = len({item[1] for item in entries})
        if unique >= threshold:
            self.trigger(
                kind="port_scan",
                src=src,
                dst=dst,
                dst_port=port_int,
                protocol=str(record.get("proto") or "tcp"),
                details={
                    "unique_ports": unique,
                    "window_seconds": window,
                    "threshold": threshold,
                    "record": record,
                },
                window_start=entries[0][0],
            )

    def _handle_dns(self, record: dict[str, Any]) -> None:
        self.stats["dns_records"] += 1
        if not self.dns_config.get("enabled", True):
            return
        src = str(record.get("id.orig_h") or "")
        if not src or self._whitelisted(src):
            return
        try:
            ts = float(record.get("ts") or 0.0)
        except (TypeError, ValueError):
            return
        query = str(record.get("query") or "")
        rcode = record.get("rcode")
        long_query = len(query) >= int(self.dns_config.get("min_query_length", 60))
        failed = str(rcode) not in {"0", "0.0", "NOERROR"}
        if not (long_query or failed):
            return
        window = float(self.dns_config.get("window_seconds", 10))
        threshold = int(self.dns_config.get("min_suspicious_queries", 30))
        entries = self.dns_events[src]
        entries.append((ts, query))
        while entries and entries[0][0] < ts - window:
            entries.popleft()
        if len(entries) >= threshold:
            self.trigger(
                kind="dns_anomaly",
                src=src,
                dst=str(record.get("id.resp_h") or "") or None,
                dst_port=53,
                protocol="udp",
                details={
                    "suspicious_queries": len(entries),
                    "window_seconds": window,
                    "threshold": threshold,
                    "sample_query": query,
                    "record": record,
                },
                window_start=entries[0][0],
            )

    def poll(self) -> int:
        processed = 0
        for filename, handler in (("conn.log", self._handle_conn), ("dns.log", self._handle_dns)):
            state = self.states[filename]
            for _line_number, _offset, text in read_new_lines(state):
                processed += 1
                try:
                    record = json.loads(text)
                    if isinstance(record, dict):
                        handler(record)
                except ValueError:
                    continue
            self._save_state()
        self._save_status()
        return processed

    def run_forever(self) -> None:
        running = True

        def stop(_signum, _frame):
            nonlocal running
            running = False

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        self._save_status()
        while running:
            try:
                self.poll()
            except Exception as exc:  # noqa: BLE001
                self.stats["last_error"] = f"{type(exc).__name__}: {exc}"
                self._save_status()
            time.sleep(float(self.config.get("poll_interval_seconds", 0.5)))


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase-3 Zeek behaviour detector")
    parser.add_argument(
        "--config",
        default=os.environ.get("PHASE3_DETECTOR_CONFIG", "gateway/policy_detector/config.json"),
    )
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    detector = BehaviourDetector(_load_config(args.config))
    if args.once:
        detector.poll()
        print(json.dumps(detector.stats, ensure_ascii=False))
        return 0
    detector.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
