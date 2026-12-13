"""Signed, process-local sessions for the isolated demo service."""

import hashlib
import hmac
import time
from uuid import UUID, uuid4

COOKIE_NAME = "web_lab_session"
SESSION_TTL = 1800


def issue(secret: bytes) -> tuple[UUID, str]:
    session_id = uuid4()
    payload = f"{session_id.hex}.{int(time.time()) + SESSION_TTL}"
    signature = hmac.new(secret, payload.encode(), hashlib.sha256).hexdigest()
    return session_id, f"{payload}.{signature}"


def verify(secret: bytes, cookie: str) -> UUID | None:
    if len(cookie) > 128 or not cookie.isascii():
        return None
    try:
        raw_id, expires, signature = cookie.split(".")
        session_id = UUID(hex=raw_id)
        expires_at = int(expires)
    except ValueError:
        return None
    expected = hmac.new(secret, f"{raw_id}.{expires}".encode(), hashlib.sha256).hexdigest()
    if expires_at <= time.time() or not hmac.compare_digest(signature, expected):
        return None
    return session_id
