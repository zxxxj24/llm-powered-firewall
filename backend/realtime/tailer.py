"""Bounded, rotation-aware JSON-lines tailer.

Each source is independent.  A source tracks the file inode and byte offset in
the collector state file.  If the file is truncated or replaced (Zeek/Suricata
log rotation), the reader starts from byte 0 and relies on deterministic event
IDs to make replay harmless.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator


@dataclass
class TailState:
    path: str
    inode: int = 0
    offset: int = 0
    line_number: int = 0

    @classmethod
    def from_dict(cls, value: dict) -> "TailState":
        return cls(
            path=str(value.get("path", "")),
            inode=int(value.get("inode", 0) or 0),
            offset=int(value.get("offset", 0) or 0),
            line_number=int(value.get("line_number", 0) or 0),
        )

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "inode": self.inode,
            "offset": self.offset,
            "line_number": self.line_number,
        }


def read_new_lines(
    state: TailState,
    *,
    max_lines: int = 10000,
    max_bytes: int = 8 * 1024 * 1024,
) -> Iterator[tuple[int, int, str]]:
    """Yield ``(line_number, byte_offset, text)`` for complete new lines.

    The caller must persist ``state.offset`` and ``state.line_number`` after it
    has durably handled each yielded record.  Partial trailing lines are left
    for the next poll.
    """

    path = Path(state.path)
    try:
        stat = path.stat()
    except FileNotFoundError:
        return
    if not path.is_file():
        return

    identity = int(getattr(stat, "st_ino", 0) or 0)
    if identity != state.inode or stat.st_size < state.offset:
        state.inode = identity
        state.offset = 0
        state.line_number = 0

    if stat.st_size <= state.offset:
        return

    read_bytes = 0
    yielded = 0
    with path.open("rb") as handle:
        handle.seek(state.offset)
        while yielded < max_lines and read_bytes < max_bytes:
            start = handle.tell()
            raw = handle.readline()
            if not raw:
                break
            if not raw.endswith(b"\n"):
                # Writer is mid-line; do not advance past it.
                break
            read_bytes += len(raw)
            yielded += 1
            state.offset = handle.tell()
            state.line_number += 1
            yield state.line_number, start, raw.decode("utf-8", errors="replace").rstrip("\r\n")


def file_identity(path: str | Path) -> int:
    try:
        return int(os.stat(path).st_ino)
    except OSError:
        return 0
