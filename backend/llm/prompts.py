"""Versioned prompt loading.

The prompt is a contract artefact, not a string literal, so it lives in
``configs/llm/<version>.md`` and is loaded by the version recorded in the
verdict.  A missing prompt file is a hard error: falling back to an inline
default would let a release ship with a prompt nobody reviewed.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_PROMPT_DIR = _REPO_ROOT / "configs" / "llm"


class PromptNotFound(RuntimeError):
    pass


@lru_cache(maxsize=None)
def load_prompt(version: str) -> str:
    """Return the prompt text for ``version`` (e.g. ``policy-v1``)."""
    if not version or "/" in version or "\\" in version or ".." in version:
        raise PromptNotFound(f"invalid prompt version {version!r}")
    path = _PROMPT_DIR / f"{version}.md"
    if not path.is_file():
        raise PromptNotFound(f"prompt file not found: {path}")
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        raise PromptNotFound(f"prompt file is empty: {path}")
    return text
