"""Canonical content digest and webhook HMAC signature helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


def canonical_digest(payload: Any) -> str:
    """Compute deterministic SHA-256 hex digest over canonical JSON payload."""
    encoded = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def sign_webhook_payload(body_bytes: bytes, secret: str) -> str:
    """Compute GitHub-style sha256=... HMAC signature for outbound webhooks."""
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"
