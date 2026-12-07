"""Authentication, OAuth-style claims validation, and HMAC preflight tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from agentconnect.config import Settings
from agentconnect.models import CallerPrincipal


class AuthenticationError(PermissionError):
    """Raised when bearer token or identity claims fail verification."""


class PreflightTokenError(ValueError):
    """Raised when a required preflight_token is missing, invalid, or expired."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    padding = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(raw + padding)


def _sign_hs256(signing_input: bytes, secret_key: str) -> str:
    sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return _b64url_encode(sig)


def issue_access_token(
    settings: Settings,
    *,
    user_id: str,
    agent_id: str = "agent-cli",
    workspace_id: str | None = None,
    groups: list[str] | None = None,
    scopes: list[str] | None = None,
    ttl_seconds: int = 86400 * 30,
) -> str:
    """Issue a signed HS256 JWT bearing OAuth2.1-style aud, iss, sub, and RBAC claims."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "iss": settings.token_issuer,
        "aud": settings.token_audience,
        "sub": user_id,
        "agent_id": agent_id,
        "workspace_id": workspace_id or settings.workspace_id,
        "groups": groups or [],
        "scopes": scopes or ["agent:read", "agent:write"],
        "iat": now,
        "exp": now + ttl_seconds,
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig_b64 = _sign_hs256(signing_input, settings.secret_key)
    return f"{h_b64}.{p_b64}.{sig_b64}"


def verify_access_token(token: str, settings: Settings) -> CallerPrincipal:
    """Verify JWT signature, expiry, issuer, and audience to construct CallerPrincipal."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise AuthenticationError("Malformed bearer token")

    h_b64, p_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(h_b64))
        claims: dict[str, Any] = json.loads(_b64url_decode(p_b64))
    except Exception as exc:  # noqa: BLE001
        raise AuthenticationError("Invalid token encoding") from exc

    if header.get("alg") != "HS256":
        raise AuthenticationError("Unsupported token algorithm")

    expected_sig = _sign_hs256(f"{h_b64}.{p_b64}".encode("ascii"), settings.secret_key)
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise AuthenticationError("Invalid token signature")

    now = int(time.time())
    exp = claims.get("exp")
    if not isinstance(exp, int) or exp < now:
        raise AuthenticationError("Token expired")

    if claims.get("iss") != settings.token_issuer:
        raise AuthenticationError("Invalid token issuer (iss)")

    aud = claims.get("aud")
    valid_aud = (
        aud == settings.token_audience
        if isinstance(aud, str)
        else isinstance(aud, list) and settings.token_audience in aud
    )
    if not valid_aud:
        raise AuthenticationError("Invalid token audience (aud)")

    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise AuthenticationError("Token missing subject (sub)")

    return CallerPrincipal(
        user_id=sub,
        agent_id=str(claims.get("agent_id") or f"agent-{sub}"),
        workspace_id=str(claims.get("workspace_id") or settings.workspace_id),
        groups=list(claims.get("groups") or []),
        scopes=list(claims.get("scopes") or ["agent:read", "agent:write"]),
        auth_method="jwt_hs256",
    )


def issue_preflight_token(
    principal: CallerPrincipal,
    query_fingerprint: str,
    settings: Settings,
) -> tuple[str, int]:
    """Issue short-lived HMAC preflight token proving check_goals ran before write."""
    exp = int(time.time()) + settings.preflight_ttl_seconds
    payload = {
        "u": principal.user_id,
        "w": principal.workspace_id,
        "q": query_fingerprint[:64],
        "exp": exp,
        "typ": "preflight",
    }
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _sign_hs256(p_b64.encode("ascii"), settings.secret_key)
    return f"pft_{p_b64}.{sig}", exp


def verify_preflight_token(
    token: str | None,
    principal: CallerPrincipal,
    settings: Settings,
) -> None:
    """Validate preflight token matches caller identity, workspace, and expiry."""
    if not settings.require_preflight_token:
        return
    if not token or not token.startswith("pft_"):
        raise PreflightTokenError(
            "Missing valid preflight_token. Call check_goals first before publishing."
        )
    raw = token[4:]
    if "." not in raw:
        raise PreflightTokenError("Malformed preflight_token")
    p_b64, sig = raw.split(".", 1)
    expected = _sign_hs256(p_b64.encode("ascii"), settings.secret_key)
    if not hmac.compare_digest(sig, expected):
        raise PreflightTokenError("Invalid preflight_token signature")
    try:
        payload = json.loads(_b64url_decode(p_b64))
    except Exception as exc:  # noqa: BLE001
        raise PreflightTokenError("Invalid preflight_token payload") from exc

    if payload.get("typ") != "preflight":
        raise PreflightTokenError("Wrong token type")
    if int(payload.get("exp", 0)) < int(time.time()):
        raise PreflightTokenError("preflight_token expired; re-run check_goals")
    if payload.get("u") != principal.user_id or payload.get("w") != principal.workspace_id:
        raise PreflightTokenError("preflight_token does not match authenticated caller")
