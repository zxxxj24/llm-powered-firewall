from __future__ import annotations

from pathlib import Path

from backend.core.config import get_settings
from backend.core.exceptions import AppError


def sample_root() -> Path:
    return Path(get_settings().sample_dir).resolve()


def resolve_sample(name: str) -> Path:
    """Only a plain .pcap/.pcapng filename inside the configured sample dir."""
    if not name or Path(name).name != name:
        raise AppError("pcap_file must be a plain filename", status_code=400, code="invalid_sample")
    if not name.lower().endswith((".pcap", ".pcapng")):
        raise AppError("pcap_file must end with .pcap or .pcapng", status_code=400, code="invalid_sample")
    root = sample_root()
    candidate = (root / name).resolve()
    if candidate.parent != root:
        raise AppError("pcap_file escapes the sample directory", status_code=400, code="invalid_sample")
    if not candidate.is_file():
        raise AppError("pcap sample not found", status_code=404, code="sample_not_found")
    if candidate.stat().st_size < 24:
        raise AppError("pcap sample is too small", status_code=400, code="invalid_sample")
    with candidate.open("rb") as handle:
        magic = handle.read(4)
    if magic not in {
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
    }:
        raise AppError("pcap sample has an invalid magic header", status_code=400, code="invalid_sample")
    return candidate


def list_samples() -> list[dict[str, int | str]]:
    root = sample_root()
    if not root.is_dir():
        return []
    files = []
    for path in sorted(root.iterdir()):
        if path.is_file() and path.suffix.lower() in {".pcap", ".pcapng"}:
            files.append({"name": path.name, "size": path.stat().st_size})
    return files
