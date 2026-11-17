"""Minimal, auditable nftables executor for Phase-3 dynamic IP blocking.

The table lives in the ``netdev`` family with ingress hooks on the two
transparent-bridge ports.  The ingress hook runs before Suricata's AF_PACKET
sockets receive the frame, so a later block really prevents the packet from
reaching the IPS/forwarding path.  The set uses kernel timeouts; expiry is
therefore enforced by the kernel even if this process is stopped.

For the isolated laboratory the executor can target a named network namespace
(``netns``); in production it runs in the host namespace.
"""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any


class NftablesError(RuntimeError):
    pass


class NftablesExecutor:
    def __init__(
        self,
        *,
        table: str = "phase3",
        set_v4: str = "blocked_v4",
        set_v6: str = "blocked_v6",
        interfaces: list[str] | None = None,
        netns: str | None = None,
    ) -> None:
        self.table = table
        self.set_v4 = set_v4
        self.set_v6 = set_v6
        self.interfaces = interfaces or ["wan0", "lan0"]
        self.netns = netns

    def _run(self, args: list[str], *, timeout: float = 8.0) -> subprocess.CompletedProcess[str]:
        if shutil.which("nft") is None:
            raise NftablesError("nft executable not found")
        command = list(args)
        if self.netns:
            if shutil.which("ip") is None:
                raise NftablesError("ip executable not found while netns is configured")
            command = ["ip", "netns", "exec", self.netns, *command]
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def _nft(self, *args: str, timeout: float = 8.0) -> subprocess.CompletedProcess[str]:
        return self._run(["nft", *args], timeout=timeout)

    def _base_ruleset(self) -> str:
        chains = []
        for interface in self.interfaces:
            safe = interface.replace('"', "")
            chains.append(
                f'  chain ingress_{safe} {{\n'
                f'    type filter hook ingress device "{safe}" priority -300; policy accept;\n'
                f"    ip saddr @{self.set_v4} counter drop\n"
                f"    ip daddr @{self.set_v4} counter drop\n"
                f"    ip6 saddr @{self.set_v6} counter drop\n"
                f"    ip6 daddr @{self.set_v6} counter drop\n"
                f"  }}\n"
            )
        return (
            f"table netdev {self.table} {{\n"
            f"  set {self.set_v4} {{ type ipv4_addr; flags timeout; }}\n"
            f"  set {self.set_v6} {{ type ipv6_addr; flags timeout; }}\n"
            + "".join(chains)
            + "}\n"
        )

    def ensure_table(self) -> dict[str, Any]:
        check = self._nft("list", "table", "netdev", self.table)
        if check.returncode == 0:
            for set_name in (self.set_v4, self.set_v6):
                listed = self._nft("list", "set", "netdev", self.table, set_name)
                if listed.returncode != 0:
                    raise NftablesError(
                        f"table netdev {self.table} exists but set {set_name} is missing; "
                        "refusing to continue with an incomplete ruleset"
                    )
            return {
                "created": False,
                "table": f"netdev {self.table}",
                "interfaces": self.interfaces,
                "netns": self.netns,
            }

        stderr = check.stderr or ""
        if "No such file or directory" not in stderr and "does not exist" not in stderr:
            raise NftablesError(f"cannot query nftables table: {stderr.strip()}")

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".nft", delete=False, encoding="utf-8"
        ) as handle:
            handle.write(self._base_ruleset())
            path = Path(handle.name)
        try:
            loaded = self._nft("-f", str(path))
        finally:
            path.unlink(missing_ok=True)
        if loaded.returncode != 0:
            raise NftablesError(f"failed to load base nftables ruleset: {loaded.stderr.strip()}")
        return {
            "created": True,
            "table": f"netdev {self.table}",
            "interfaces": self.interfaces,
            "netns": self.netns,
        }

    def _address_set(self, value: str) -> tuple[str, str]:
        address = ipaddress.ip_address(value)
        if address.version == 4:
            return self.set_v4, str(address)
        return self.set_v6, str(address)

    def block(self, value: str, ttl_seconds: int) -> dict[str, Any]:
        set_name, address = self._address_set(value)
        # Reset an existing element so the TTL is refreshed deterministically.
        self._nft("delete", "element", "netdev", self.table, set_name, "{", address, "}")
        result = self._nft(
            "add",
            "element",
            "netdev",
            self.table,
            set_name,
            "{",
            address,
            "timeout",
            f"{max(1, int(ttl_seconds))}s",
            "}",
        )
        if result.returncode != 0:
            raise NftablesError(f"nft add element failed: {result.stderr.strip()}")
        verify = self._nft("list", "set", "netdev", self.table, set_name)
        if verify.returncode != 0 or address not in (verify.stdout or ""):
            raise NftablesError("nftables set does not contain the requested address after add")
        return {
            "table": f"netdev {self.table}",
            "set": set_name,
            "address": address,
            "ttl_seconds": max(1, int(ttl_seconds)),
            "verified": True,
        }

    def unblock(self, value: str) -> dict[str, Any]:
        set_name, address = self._address_set(value)
        result = self._nft(
            "delete", "element", "netdev", self.table, set_name, "{", address, "}"
        )
        missing = (
            result.returncode != 0
            and "No such file or directory" not in (result.stderr or "")
            and "does not exist" not in (result.stderr or "")
        )
        if missing:
            raise NftablesError(f"nft delete element failed: {result.stderr.strip()}")
        return {
            "table": f"netdev {self.table}",
            "set": set_name,
            "address": address,
            "deleted": result.returncode == 0,
        }

    def list_table(self) -> str:
        result = self._nft("list", "table", "netdev", self.table)
        if result.returncode != 0:
            raise NftablesError(f"nft list table failed: {result.stderr.strip()}")
        return result.stdout

    def health(self) -> dict[str, Any]:
        try:
            text = self.list_table()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}
        return {
            "ok": True,
            "table": f"netdev {self.table}",
            "has_v4_set": self.set_v4 in text,
            "has_v6_set": self.set_v6 in text,
            "interfaces": self.interfaces,
            "netns": self.netns,
        }
