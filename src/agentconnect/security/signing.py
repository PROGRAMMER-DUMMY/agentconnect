"""Canonical content digest, webhook HMAC signing, and SSRF validation."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
import time
from typing import Any
from urllib.parse import urlparse


class UnsafeWebhookURLError(ValueError):
    """Raised when an outbound webhook URL violates HTTPS or SSRF network policy."""


def canonical_digest(payload: Any) -> str:
    """Compute deterministic SHA-256 hex digest over canonical JSON payload."""
    encoded = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def sign_webhook_payload(body_bytes: bytes, secret: str, *, timestamp: int | None = None) -> str:
    """Compute timestamp-bound HMAC-SHA256 webhook signature (t=...,v1=...)."""
    ts = int(time.time()) if timestamp is None else timestamp
    signed_payload = f"{ts}.".encode("ascii") + body_bytes
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={digest}"


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_webhook_url(url: str, *, allow_private: bool = False) -> str:
    """Validate webhook URL scheme and reject SSRF targets (loopback/private/metadata)."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise UnsafeWebhookURLError(f"Unsupported webhook scheme '{parsed.scheme}'")
    if not allow_private and scheme != "https":
        raise UnsafeWebhookURLError("Outbound webhooks require https:// when private mode is off")
    hostname = parsed.hostname
    if not hostname:
        raise UnsafeWebhookURLError("Webhook URL missing hostname")

    if allow_private:
        return url.strip()

    if hostname.lower() in {"localhost", "metadata.google.internal"}:
        raise UnsafeWebhookURLError(f"Blocked restricted webhook hostname '{hostname}'")

    try:
        ip_literal = ipaddress.ip_address(hostname)
        if _is_disallowed_ip(ip_literal):
            raise UnsafeWebhookURLError(f"Blocked non-public webhook IP '{hostname}'")
        return url.strip()
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeWebhookURLError(f"Cannot resolve webhook host '{hostname}'") from exc

    for _, _, _, _, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if _is_disallowed_ip(ip_obj):
            raise UnsafeWebhookURLError(
                f"Webhook host '{hostname}' resolves to non-public IP '{ip_str}'"
            )
    return url.strip()
