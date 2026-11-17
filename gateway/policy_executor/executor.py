#!/usr/bin/env python3
"""Phase-3 policy executor.

Reads approved/revocation requests from PostgreSQL, applies them through the
nftables ``netdev`` ingress sets and records an explicit enforcement result.
A successful ``nft`` call is *not* treated as proof that a target stopped
receiving traffic; the acceptance test must observe the target independently.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sqlalchemy import select  # noqa: E402
from sqlalchemy.dialects.postgresql import insert as pg_insert  # noqa: E402

from backend.db.session import SessionLocal  # noqa: E402
from backend.models.policy import Policy, PolicyEnforcement  # noqa: E402
from backend.models.security_event import SecurityEvent  # noqa: E402
from backend.policy.service import (  # noqa: E402
    approved_policies,
    expired_active_policies,
    mark_applied,
    mark_expired,
    mark_failed,
    mark_revoked,
    revoke_requested_policies,
)
from gateway.policy_executor.suricata import SuricataDatasetExecutor  # noqa: E402


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _load_config(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError("executor config must be a JSON object")
    return value


class PolicyExecutor:
    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.dataset = SuricataDatasetExecutor(
            socket_path=config.get(
                "suricata_socket", "/var/run/suricata/suricata-command.socket"
            ),
            dataset=config.get("dataset", "phase3_blocked"),
            set_type=config.get("set_type", "ip"),
        )
        self.status_file = Path(
            config.get("status_file", "/var/lib/phase3/policy-executor-status.json")
        )
        self.active_state_file = Path(
            config.get("active_state_file", "/var/lib/phase3/policy-active.json")
        )
        self.poll_interval = float(config.get("poll_interval_seconds", 1.0))
        self.active: dict[str, str] = {}
        self._reconciled = False
        self._load_active_state()
        self.stats = {
            "applied": 0,
            "revoked": 0,
            "expired": 0,
            "failed": 0,
            "last_error": None,
            "dataset_ready": False,
            "updated_at": _now().isoformat(),
        }

    def _load_active_state(self) -> None:
        try:
            if self.active_state_file.is_file():
                value = json.loads(self.active_state_file.read_text(encoding="utf-8"))
                if isinstance(value, dict):
                    self.active = {str(k): str(v) for k, v in value.items()}
        except (OSError, ValueError):
            self.active = {}

    def _save_active_state(self) -> None:
        self.active_state_file.parent.mkdir(parents=True, exist_ok=True)
        temp = self.active_state_file.with_suffix(".tmp")
        temp.write_text(
            json.dumps(self.active, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        os.replace(temp, self.active_state_file)

    def _cleanup_expired_active(self) -> None:
        """Remove dataset entries whose local TTL elapsed, even if DB is down."""

        now = _now()
        changed = False
        for address, expires in list(self.active.items()):
            try:
                expiry = datetime.fromisoformat(expires)
            except ValueError:
                expiry = now
            if expiry > now:
                continue
            try:
                self.dataset.unblock(address)
            except Exception as exc:  # noqa: BLE001 - retry next loop
                self.stats["last_error"] = f"local TTL cleanup failed for {address}: {exc}"
                continue
            self.active.pop(address, None)
            changed = True
            self.stats["expired"] += 1
        if changed:
            self._save_active_state()

    def _save_status(self) -> None:
        self.status_file.parent.mkdir(parents=True, exist_ok=True)
        self.stats["updated_at"] = _now().isoformat()
        temp = self.status_file.with_suffix(".tmp")
        temp.write_text(json.dumps(self.stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(temp, self.status_file)

    def ensure_dataset(self) -> None:
        try:
            self.dataset.ensure_dataset()
            self.stats["dataset_ready"] = True
            self.stats["last_error"] = None
            if not self._reconciled:
                self.reconcile_dataset()
                self._reconciled = True
        except Exception as exc:  # noqa: BLE001 - forwarding must continue
            self.stats["dataset_ready"] = False
            self.stats["last_error"] = (
                f"Suricata dataset unavailable: {type(exc).__name__}: {exc}"
            )

    def reconcile_dataset(self) -> None:
        """Rebuild the in-memory dataset from active policies.

        Suricata's dataset has no durable state in this deployment (the rule
        intentionally omits ``state``).  This avoids resurrecting an expired
        block after a Suricata restart.  On executor start we clear the dataset
        and re-add only unexpired active policies from PostgreSQL; if the DB is
        unavailable, the local TTL state file is used.
        """

        now = _now()
        desired: dict[str, int] = {}
        try:
            with SessionLocal() as db:
                rows = db.scalars(
                    select(Policy).where(
                        Policy.state == "active",
                        Policy.action == "block",
                        Policy.expires_at.is_not(None),
                        Policy.expires_at > now,
                    )
                ).all()
                for policy in rows:
                    src = str((policy.selector or {}).get("src_ip") or "")
                    if not src or policy.expires_at is None:
                        continue
                    remaining = int((policy.expires_at - now).total_seconds())
                    if remaining > 0:
                        desired[src] = remaining
        except Exception as exc:  # noqa: BLE001 - DB may be down
            self.stats["last_error"] = (
                f"DB unavailable during dataset reconcile, using local state: "
                f"{type(exc).__name__}: {exc}"
            )
            for src, expires in self.active.items():
                try:
                    remaining = int((datetime.fromisoformat(expires) - now).total_seconds())
                except ValueError:
                    continue
                if remaining > 0:
                    desired[src] = remaining

        self.dataset.clear()
        refreshed: dict[str, str] = {}
        for src, ttl in desired.items():
            self.dataset.block(src, ttl)
            refreshed[src] = (now + timedelta(seconds=ttl)).isoformat()
        self.active = refreshed
        self._save_active_state()
        self.stats["reconciled_entries"] = len(refreshed)

    def _policy_event(
        self,
        db,
        policy: Policy,
        enforcement: PolicyEnforcement,
        state: str,
    ) -> None:
        selector = policy.selector or {}
        event_id = f"policy:{policy.policy_id}:{state}:{enforcement.enforcement_id}"
        row = {
            "id": uuid.uuid4(),
            "event_id": event_id[:128],
            "event_time": _now(),
            "source": "policy",
            "event_type": "policy_action",
            "protocol": selector.get("protocol")
            if selector.get("protocol") not in (None, "any")
            else None,
            "src_ip": selector.get("src_ip"),
            "src_port": None,
            "dst_ip": selector.get("dst_ip"),
            "dst_port": selector.get("dst_port"),
            "direction": None,
            "severity": 0,
            "label": "unknown",
            "attack_type": None,
            "collector": "policy-executor",
            "ingest_time": _now(),
            "ingress_interface": None,
            "traffic_direction": selector.get("direction"),
            "action": policy.action,
            "verdict": "unknown",
            "flow_id": None,
            "raw_ref": None,
            "policy_id": policy.policy_id,
            "raw_data": {
                "policy_id": str(policy.policy_id),
                "enforcement_id": str(enforcement.enforcement_id),
                "selector": selector,
                "reason": policy.reason,
            },
            "normalized_data": {
                "state": state,
                "executor": enforcement.executor,
                "target": enforcement.target,
                "ttl_seconds": policy.ttl_seconds,
                "note": (
                    "policy/enforcement state only; independent target-side evidence "
                    "is required before claiming traffic was blocked"
                ),
            },
            "detection_task_id": None,
        }
        db.execute(
            pg_insert(SecurityEvent.__table__)
            .values([row])
            .on_conflict_do_nothing(index_elements=["event_id"])
        )
        db.commit()

    def apply_approved(self) -> None:
        """Consume ``approved`` policies only.

        ``pending``/``validated`` rows never reach this method: they are policy
        centre internal states awaiting validation or authorisation.
        """
        with SessionLocal() as db:
            for policy in approved_policies(db):
                selector = policy.selector or {}
                src = str(selector.get("src_ip") or "")
                target = f"dataset:{self.dataset.dataset}:{src}"
                if not src:
                    mark_failed(
                        db,
                        policy,
                        executor="suricata-dataset",
                        target=policy.policy_id.hex,
                        error_message="selector.src_ip missing",
                    )
                    self.stats["failed"] += 1
                    continue
                if policy.action == "block":
                    try:
                        result = self.dataset.block(src, policy.ttl_seconds)
                    except Exception as exc:  # noqa: BLE001
                        mark_failed(
                            db,
                            policy,
                            executor="suricata-dataset",
                            target=target,
                            error_message=f"{type(exc).__name__}: {exc}",
                        )
                        self.stats["failed"] += 1
                        self.stats["last_error"] = f"block failed for {src}: {exc}"
                        continue
                    enforcement = mark_applied(
                        db,
                        policy,
                        executor="suricata-dataset",
                        target=target,
                        result=result,
                    )
                    self.active[src] = (
                        _now() + timedelta(seconds=policy.ttl_seconds)
                    ).isoformat()
                    self._save_active_state()
                    self._policy_event(db, policy, enforcement, "applied")
                    self.stats["applied"] += 1
                else:
                    enforcement = mark_applied(
                        db,
                        policy,
                        executor="none",
                        target="none",
                        result={"note": "alert/allow policy has no data-plane action"},
                    )
                    self._policy_event(db, policy, enforcement, "applied")
                    self.stats["applied"] += 1

    def revoke_pending(self) -> None:
        with SessionLocal() as db:
            for policy in revoke_requested_policies(db):
                selector = policy.selector or {}
                src = str(selector.get("src_ip") or "")
                if policy.action == "block" and src:
                    try:
                        result = self.dataset.unblock(src)
                    except Exception as exc:  # noqa: BLE001
                        policy.last_error = f"revoke failed: {type(exc).__name__}: {exc}"
                        db.commit()
                        self.stats["failed"] += 1
                        self.stats["last_error"] = policy.last_error
                        continue
                    self.active.pop(src, None)
                    self._save_active_state()
                else:
                    result = {"note": "no inline element for this policy action"}
                enforcement = mark_revoked(
                    db,
                    policy,
                    executor="suricata-dataset" if policy.action == "block" else "none",
                    target=f"dataset:{self.dataset.dataset}:{src}" if src else "none",
                    result=result,
                )
                self._policy_event(db, policy, enforcement, "revoked")
                self.stats["revoked"] += 1

    def expire_active(self) -> None:
        with SessionLocal() as db:
            for policy in expired_active_policies(db):
                selector = policy.selector or {}
                src = str(selector.get("src_ip") or "")
                if policy.action == "block" and src:
                    try:
                        result = self.dataset.unblock(src)
                    except Exception as exc:  # noqa: BLE001
                        result = {"note": f"cleanup after dataset TTL failed: {exc}"}
                    self.active.pop(src, None)
                    self._save_active_state()
                else:
                    result = {"note": "no inline element for this policy action"}
                mark_expired(db, policy)
                self.stats["expired"] += 1

    def run_once(self) -> None:
        if not self.stats["dataset_ready"]:
            self.ensure_dataset()
        if not self.stats["dataset_ready"]:
            self._save_status()
            return
        try:
            self._cleanup_expired_active()
            self.apply_approved()
            self.revoke_pending()
            self.expire_active()
            self.stats["last_error"] = None
        except Exception as exc:  # noqa: BLE001 - keep gateway forwarding
            self.stats["last_error"] = f"{type(exc).__name__}: {exc}"
        self._save_status()

    def run_forever(self) -> None:
        running = True

        def stop(_signum, _frame):
            nonlocal running
            running = False

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        self.ensure_dataset()
        self._save_status()
        while running:
            self.run_once()
            time.sleep(self.poll_interval)


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase-3 Suricata-dataset policy executor")
    parser.add_argument(
        "--config",
        default=os.environ.get("PHASE3_EXECUTOR_CONFIG", "gateway/policy-executor/config.json"),
    )
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--reconcile", action="store_true")
    args = parser.parse_args()
    executor = PolicyExecutor(_load_config(args.config))
    if args.reconcile:
        executor.ensure_dataset()
        print(json.dumps(executor.stats, ensure_ascii=False))
        return 0
    if args.once:
        executor.run_once()
        print(json.dumps(executor.stats, ensure_ascii=False))
        return 0
    executor.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
