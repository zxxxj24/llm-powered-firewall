"""Suricata dataset executor for the AF_PACKET IPS inline path.

Why this exists instead of nftables only
----------------------------------------
The lab proved that nftables ``netdev`` ingress/egress hooks do not stop a
frame that Suricata's AF_PACKET IPS socket has already received and is about to
forward: the nft counter incremented while the target still answered.  The
only reliable inline enforcement point is Suricata itself.  A single dynamic
dataset plus two ``drop ip`` rules provides real synchronous DROP verdicts.
nftables remains useful for host-stack traffic, but must not be claimed as the
transparent-bridge blocker.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any


class SuricataDatasetError(RuntimeError):
    pass


class SuricataDatasetExecutor:
    def __init__(
        self,
        *,
        socket_path: str = "/var/run/suricata/suricata-command.socket",
        dataset: str = "phase3_blocked",
        set_type: str = "ip",
        suricatasc: str = "suricatasc",
    ) -> None:
        self.socket_path = socket_path
        self.dataset = dataset
        self.set_type = set_type
        self.suricatasc = suricatasc

    def _command(self, command: str) -> dict[str, Any]:
        if shutil.which(self.suricatasc) is None:
            raise SuricataDatasetError(f"{self.suricatasc} executable not found")
        result = subprocess.run(
            [self.suricatasc, "-c", command, self.socket_path],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        text = (result.stdout or "").strip()
        if not text:
            raise SuricataDatasetError(
                f"suricatasc returned no JSON (rc={result.returncode}): {result.stderr.strip()}"
            )
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SuricataDatasetError(f"invalid suricatasc JSON: {text[:500]}") from exc
        if not isinstance(payload, dict):
            raise SuricataDatasetError(f"unexpected suricatasc payload: {payload!r}")
        return payload

    def _expect_ok(self, command: str) -> dict[str, Any]:
        payload = self._command(command)
        if payload.get("return") != "OK":
            raise SuricataDatasetError(
                f"suricatasc command failed: {command}: {payload.get('message')}"
            )
        return payload

    def health(self) -> dict[str, Any]:
        try:
            uptime = self._command("uptime")
            lookup = self._command(f"dataset-lookup {self.dataset} {self.set_type} 192.0.2.254")
            message = str(lookup.get("message", ""))
            exists = "no such set" not in message.lower() and "unknown" not in message.lower()
            return {
                "ok": uptime.get("return") == "OK" and exists,
                "engine": uptime.get("return") == "OK",
                "dataset": self.dataset,
                "dataset_exists": exists,
                "message": message,
            }
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "dataset": self.dataset, "error": str(exc)}

    def ensure_dataset(self) -> dict[str, Any]:
        health = self.health()
        if not health.get("ok"):
            raise SuricataDatasetError(f"dataset is not ready: {health}")
        return health

    def block(self, value: str, ttl_seconds: int) -> dict[str, Any]:
        payload = self._expect_ok(f"dataset-add {self.dataset} {self.set_type} {value}")
        lookup = self._command(f"dataset-lookup {self.dataset} {self.set_type} {value}")
        if lookup.get("return") != "OK":
            raise SuricataDatasetError(
                f"dataset lookup after add failed: {lookup.get('message')}"
            )
        return {
            "executor": "suricata-dataset",
            "dataset": self.dataset,
            "address": value,
            "ttl_seconds": max(1, int(ttl_seconds)),
            "verified": True,
            "message": payload.get("message"),
        }

    def unblock(self, value: str) -> dict[str, Any]:
        payload = self._command(f"dataset-remove {self.dataset} {self.set_type} {value}")
        # Removing a missing item is not a failure for revocation.
        if payload.get("return") != "OK" and "not found" not in str(
            payload.get("message", "")
        ).lower():
            raise SuricataDatasetError(
                f"dataset remove failed: {payload.get('message')}"
            )
        return {
            "executor": "suricata-dataset",
            "dataset": self.dataset,
            "address": value,
            "deleted": payload.get("return") == "OK",
            "message": payload.get("message"),
        }

    def clear(self) -> dict[str, Any]:
        payload = self._command(f"dataset-clear {self.dataset} {self.set_type}")
        if payload.get("return") != "OK":
            raise SuricataDatasetError(f"dataset clear failed: {payload.get('message')}")
        return {"executor": "suricata-dataset", "dataset": self.dataset, "cleared": True}

    def lookup(self, value: str) -> bool:
        payload = self._command(f"dataset-lookup {self.dataset} {self.set_type} {value}")
        return payload.get("return") == "OK"
