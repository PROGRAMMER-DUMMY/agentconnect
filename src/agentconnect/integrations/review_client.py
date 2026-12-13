from __future__ import annotations

import hmac
import json
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from agentconnect.security.signing import sign_webhook_payload


def verify_review(body: bytes, headers: httpx.Headers, key: str) -> dict[str, Any]:
    timestamp = int(headers.get("X-AgentConnect-Timestamp", "0"))
    signature = headers.get("X-AgentConnect-Signature", "")
    expected = sign_webhook_payload(body, key, timestamp=timestamp)
    if (
        len(key) < 32
        or abs(time.time() - timestamp) > 300
        or not hmac.compare_digest(signature.encode(), expected.encode())
    ):
        raise ValueError("Invalid or stale review notification")
    review: dict[str, Any] = json.loads(body)
    return review


def send_response(
    callback_url: str,
    key: str,
    review: dict[str, Any],
    *,
    authenticated_user: str,
    action: str,
    reply: str | None = None,
) -> str:
    target = urlparse(callback_url)
    if not (
        target.scheme == "https"
        or (target.scheme == "http" and target.hostname in {"127.0.0.1", "::1", "localhost"})
    ):
        raise ValueError("Use HTTPS for remote review callbacks")
    if authenticated_user != review["recipient"] or action not in review["actions"]:
        raise PermissionError("The signed-in user cannot perform this action")
    response = httpx.post(
        callback_url,
        headers={"X-AgentConnect-Key": key},
        json={
            "reference": review["reference"],
            "responder": authenticated_user,
            "action": action,
            "reply": reply if action == "reply" else None,
        },
        timeout=5,
    )
    response.raise_for_status()
    return str(response.json()["status"])
