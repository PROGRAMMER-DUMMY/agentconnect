"""Authentication, OAuth-style claims validation, and HMAC preflight tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

import jwt as pyjwt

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
    jti: str | None = None,
    resource: str | None = None,
    client_id: str | None = None,
) -> str:
    """Issue a signed HS256 JWT bearing OAuth2.1-style aud, iss, sub, and RBAC claims."""
    now = int(time.time())
    resolved_scopes = list(scopes) if scopes is not None else ["agent:read", "agent:write"]
    payload: dict[str, Any] = {
        "iss": settings.token_issuer,
        "aud": settings.token_audience,
        "sub": user_id,
        "agent_id": agent_id,
        "workspace_id": workspace_id or settings.workspace_id,
        "groups": list(groups) if groups is not None else [],
        "scopes": resolved_scopes,
        "jti": jti or secrets.token_hex(16),
        "iat": now,
        "exp": now + ttl_seconds,
    }
    if resource is not None:
        payload["resource"] = resource
    if client_id is not None:
        payload["client_id"] = client_id
    return pyjwt.encode(
        payload, settings.secret_key, algorithm="HS256", headers={"kid": settings.jwt_key_id}
    )


def verify_access_token_with_claims(
    token: str, settings: Settings
) -> tuple[CallerPrincipal, dict[str, Any]]:
    """Verify JWT signature FIRST, then claims, returning (principal, claims)."""
    try:
        return _parse_access_token(token, settings)
    except (TypeError, ValueError) as exc:
        raise AuthenticationError("Malformed bearer token") from exc


def _parse_access_token(token: str, settings: Settings) -> tuple[CallerPrincipal, dict[str, Any]]:
    token = token.strip()
    if token.count(".") != 2 or not token.isascii():
        raise AuthenticationError("Malformed bearer token")
    try:
        alg = pyjwt.get_unverified_header(token).get("alg")
        if alg == "HS256":
            keys = [settings.secret_key, *settings.parsed_previous_secret_keys()]
        elif alg in ("RS256", "EdDSA", "ES256") and settings.jwt_public_key_pem.strip():
            keys = [settings.jwt_public_key_pem.strip()]
        else:
            raise AuthenticationError("Unsupported token algorithm")
        audiences = [settings.token_audience]
        if settings.validate_token_resource:
            audiences.append(f"{settings.effective_public_base_url()}/mcp")
        for key in keys:
            try:
                claims = pyjwt.decode(
                    token,
                    key,
                    algorithms=[alg],
                    issuer=settings.token_issuer,
                    audience=audiences,
                    options={"require": ["exp", "iss", "aud", "sub"]},
                )
                break
            except pyjwt.InvalidSignatureError:
                continue
        else:
            raise AuthenticationError("Invalid token signature")
    except pyjwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Token expired") from exc
    except pyjwt.InvalidAudienceError as exc:
        raise AuthenticationError("Invalid token audience (aud)") from exc
    except pyjwt.InvalidIssuerError as exc:
        raise AuthenticationError("Invalid token issuer (iss)") from exc
    except pyjwt.PyJWTError as exc:
        raise AuthenticationError("Invalid bearer token") from exc
    if type(claims["exp"]) is not int:
        raise AuthenticationError("Invalid token expiry")

    if settings.validate_token_resource:
        canonical_resource = f"{settings.effective_public_base_url()}/mcp"
        raw_res = claims.get("resource")
        if raw_res is not None and str(raw_res).rstrip("/") != canonical_resource:
            raise AuthenticationError("Token resource claim does not match MCP server URL")

    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise AuthenticationError("Token missing subject (sub)")

    raw_groups = claims.get("groups")
    raw_scopes = claims.get("scopes")
    if raw_groups is not None and not isinstance(raw_groups, list):
        raise AuthenticationError("Invalid groups claim")
    if raw_scopes is not None and not isinstance(raw_scopes, list):
        raise AuthenticationError("Invalid scopes claim")

    groups = [str(g) for g in raw_groups] if raw_groups is not None else []
    scopes = [str(s) for s in raw_scopes] if raw_scopes is not None else []

    principal = CallerPrincipal(
        user_id=sub,
        agent_id=str(claims.get("agent_id") or f"agent-{sub}"),
        workspace_id=str(claims.get("workspace_id") or settings.workspace_id),
        groups=groups,
        scopes=scopes,
        auth_method=f"jwt_{alg.lower()}",
    )
    return principal, claims


def verify_access_token(token: str, settings: Settings) -> CallerPrincipal:
    """Verify JWT signature, header, expiry, issuer, audience, and claims."""
    principal, _ = verify_access_token_with_claims(token, settings)
    return principal


def issue_preflight_token(
    principal: CallerPrincipal,
    query_fingerprint: str,
    settings: Settings,
) -> tuple[str, int]:
    """Issue short-lived HMAC preflight token proving check_goals ran before write."""
    exp = int(time.time()) + settings.preflight_ttl_seconds
    payload = {
        "u": principal.user_id,
        "a": principal.agent_id,
        "w": principal.workspace_id,
        "q": query_fingerprint[:64],
        "jti": secrets.token_hex(8),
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
    if not raw.isascii() or "." not in raw:
        raise PreflightTokenError("Malformed preflight_token")
    p_b64, sig = raw.split(".", 1)
    expected = _sign_hs256(p_b64.encode("ascii"), settings.secret_key)
    if not hmac.compare_digest(sig, expected):
        raise PreflightTokenError("Invalid preflight_token signature")
    try:
        payload: Any = json.loads(_b64url_decode(p_b64))
    except Exception as exc:  # noqa: BLE001
        raise PreflightTokenError("Invalid preflight_token payload") from exc

    if not isinstance(payload, dict) or payload.get("typ") != "preflight":
        raise PreflightTokenError("Wrong token type")
    if not isinstance(payload.get("exp"), int) or payload["exp"] <= int(time.time()):
        raise PreflightTokenError("preflight_token expired; re-run check_goals")
    if (
        payload.get("u") != principal.user_id
        or payload.get("w") != principal.workspace_id
        or payload.get("a") != principal.agent_id
    ):
        raise PreflightTokenError("preflight_token does not match authenticated caller")
