"""MCP OAuth 2.1 Authorization Server provider, PKCE flow, DCR, and CSRF-guarded consent UI."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import logging
import re
import secrets
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import anyio
import httpx
import jwt as pyjwt
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    TokenVerifier,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from agentconnect.config import Settings
from agentconnect.models import CallerPrincipal, ensure_utc, utc_now
from agentconnect.security.auth import (
    AuthenticationError,
    issue_access_token,
    verify_access_token_with_claims,
)
from agentconnect.storage.base import StorageBackend

logger = logging.getLogger("agentconnect.oauth")

_NS_CLIENT = "oauth_client"
_NS_CONSENT_TX = "oauth_consent_tx"
_NS_SSO_TX = "oauth_sso_tx"
_NS_AUTH_CODE = "oauth_code"
_NS_REFRESH = "oauth_refresh"
_NS_REVOKED_JTI = "oauth_revoked_jti"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_AGENT_DELEGABLE_SCOPES = ("agent:read", "agent:write")
_CSRF_COOKIE_NAME = "ac_oauth_csrf"
DASHBOARD_COOKIE_NAME = "ac_dash_session"
_MAX_CONSENT_ATTEMPTS = 5
_AGENT_LABEL_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_USER_ID_RE = re.compile(r"[^a-zA-Z0-9._@+-]+")


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _validate_redirect_uri(uri: Any) -> str:
    uri_str = str(uri)
    parsed = urlparse(uri_str)
    hostname = (parsed.hostname or "").lower()
    if not hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError("Invalid redirect_uri host or embedded credentials")
    if parsed.scheme == "https":
        return uri_str
    if parsed.scheme == "http" and hostname in _LOOPBACK_HOSTS:
        return uri_str
    raise ValueError(
        "redirect_uri must use https:// (or http://localhost / http://127.0.0.1 for local apps)"
    )


def _infer_agent_label(client_name: str | None, redirect_uri: str) -> str:
    host = (urlparse(redirect_uri).hostname or "").lower()
    cname = (client_name or "").strip().lower()
    if "claude." in host or "anthropic." in host or "claude" in cname:
        return "claude-web"
    if (
        "googleusercontent.com" in host
        or "gemini.google.com" in host
        or "aistudio.google.com" in host
        or "google." in host
        or "gemini" in cname
    ):
        return "gemini-web"
    if "chatgpt.com" in host or "openai.com" in host or "chatgpt" in cname:
        return "chatgpt-web"
    if client_name:
        slug = _AGENT_LABEL_RE.sub("-", cname).strip("-")
        if slug:
            return slug[:48]
    return "oauth-web-agent"


def _compute_agent_scopes(caller: CallerPrincipal, requested_scopes: list[str] | None) -> list[str]:
    """Intersect caller capabilities with delegable agent scopes (never grant human/admin)."""
    allowed_for_caller = [s for s in _AGENT_DELEGABLE_SCOPES if caller.has_scope(s)]
    if not allowed_for_caller:
        return []
    req_agent = [s for s in (requested_scopes or []) if s in _AGENT_DELEGABLE_SCOPES]
    if req_agent:
        granted = [s for s in allowed_for_caller if s in req_agent]
        return granted or (["agent:read"] if "agent:read" in allowed_for_caller else [])
    return allowed_for_caller


def verify_bearer_principal_sync(
    token: str,
    settings: Settings,
    store: StorageBackend | None = None,
) -> tuple[CallerPrincipal, dict[str, Any]]:
    """Verify JWT signature/claims and check persisted OAuth JTI revocation."""
    principal, claims = verify_access_token_with_claims(token, settings)
    jti = claims.get("jti")
    if isinstance(jti, str) and jti and store is not None:
        if store.get_oauth_record(_NS_REVOKED_JTI, jti, utc_now()) is not None:
            raise AuthenticationError("Token has been revoked")
    return principal, claims


async def verify_bearer_to_access_token(
    token: str,
    settings: Settings,
    store: StorageBackend | None = None,
) -> AccessToken | None:
    """Verify an AgentConnect JWT and enforce revocation checks cleanly."""
    try:
        principal, claims = await anyio.to_thread.run_sync(
            verify_bearer_principal_sync, token, settings, store
        )
    except AuthenticationError as exc:
        logger.warning('{"event":"auth_rejected","reason":"%s"}', str(exc).replace('"', "'"))
        return None

    expanded_scopes = list(principal.scopes)
    if "admin:*" in expanded_scopes:
        for implied in (
            "agent:read",
            "agent:write",
            "human:confirm",
            "ci:verify",
            "admin:tokens",
            "admin:seed",
        ):
            if implied not in expanded_scopes:
                expanded_scopes.append(implied)

    exp_claim = claims.get("exp")
    expires_at = int(exp_claim) if isinstance(exp_claim, int) else None
    resource = claims.get("resource")
    oauth_client_id = claims.get("client_id")
    token_client_id = (
        str(oauth_client_id)
        if isinstance(oauth_client_id, str) and oauth_client_id
        else principal.agent_id
    )
    return AccessToken(
        token=token,
        client_id=token_client_id,
        scopes=expanded_scopes,
        expires_at=expires_at,
        resource=str(resource) if isinstance(resource, str) and resource else None,
        subject=principal.user_id,
        claims={"principal": principal.model_dump()},
    )


class AgentConnectTokenVerifier(TokenVerifier):
    """Bearer JWT verifier enforcing signature, iss, aud, expiry, and revocation."""

    def __init__(self, settings: Settings, store: StorageBackend | None = None) -> None:
        self.settings = settings
        self.store = store

    async def verify_token(self, token: str) -> AccessToken | None:
        return await verify_bearer_to_access_token(token, self.settings, self.store)


class AgentConnectAuthCode(AuthorizationCode):
    """Persisted single-use PKCE authorization code bound to the approving engineer."""

    principal: dict[str, Any]


class AgentConnectRefreshToken(RefreshToken):
    """Persisted rotating OAuth refresh token bound to the approving engineer."""

    principal: dict[str, Any]


class AgentConnectOAuthProvider(
    OAuthAuthorizationServerProvider[AgentConnectAuthCode, AgentConnectRefreshToken, AccessToken]
):
    """Persistent OAuth 2.1 + PKCE + DCR provider backed by AgentConnect StorageBackend."""

    def __init__(self, settings: Settings, store: StorageBackend) -> None:
        self.settings = settings
        self.store = store

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        raw = await anyio.to_thread.run_sync(self.store.get_oauth_record, _NS_CLIENT, client_id)
        if raw is None:
            return None
        return OAuthClientInformationFull.model_validate(raw)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not client_info.redirect_uris:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="At least one redirect_uri is required",
            )
        for uri in client_info.redirect_uris:
            try:
                _validate_redirect_uri(uri)
            except ValueError as exc:
                raise RegistrationError(
                    error="invalid_redirect_uri",
                    error_description=str(exc),
                ) from exc

        await anyio.to_thread.run_sync(
            self.store.put_oauth_record,
            _NS_CLIENT,
            client_info.client_id,
            client_info.model_dump(mode="json"),
        )

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        try:
            redirect_str = _validate_redirect_uri(params.redirect_uri)
        except ValueError as exc:
            raise AuthorizeError(
                error="invalid_request",
                error_description=str(exc),
            ) from exc

        if self.settings.validate_token_resource and params.resource:
            canonical_resource = f"{self.settings.effective_public_base_url()}/mcp"
            if str(params.resource).rstrip("/") != canonical_resource:
                raise AuthorizeError(
                    error="invalid_target",
                    error_description="Requested resource does not match this MCP server",
                )

        tx_id = f"tx_{secrets.token_urlsafe(24)}"
        now = utc_now()
        exp_at = now + timedelta(minutes=10)
        tx_payload = {
            "client_id": client.client_id,
            "client_name": client.client_name or client.client_id,
            "redirect_uri": redirect_str,
            "redirect_uri_provided_explicitly": params.redirect_uri_provided_explicitly,
            "code_challenge": params.code_challenge,
            "state": params.state,
            "scopes": list(params.scopes or []),
            "resource": params.resource,
            "failed_attempts": 0,
            "expires_at": exp_at.isoformat(),
        }
        await anyio.to_thread.run_sync(
            self.store.put_oauth_record,
            _NS_CONSENT_TX,
            tx_id,
            tx_payload,
            exp_at,
        )
        base = self.settings.effective_public_base_url()
        return f"{base}/oauth/consent?tx={tx_id}"

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AgentConnectAuthCode | None:
        raw = await anyio.to_thread.run_sync(
            self.store.get_oauth_record,
            _NS_AUTH_CODE,
            _hash_token(authorization_code),
            utc_now(),
        )
        if raw is None or raw.get("client_id") != client.client_id:
            return None
        return AgentConnectAuthCode.model_validate(raw)

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AgentConnectAuthCode
    ) -> OAuthToken:
        now = utc_now()
        consumed = await anyio.to_thread.run_sync(
            self.store.consume_oauth_record,
            _NS_AUTH_CODE,
            _hash_token(authorization_code.code),
            now,
        )
        if consumed is None or consumed.get("client_id") != client.client_id:
            raise TokenError(
                error="invalid_grant",
                error_description="Authorization code has already been used or expired",
            )
        return await self._issue_token_pair(
            client_id=client.client_id,
            principal=CallerPrincipal.model_validate(consumed["principal"]),
            scopes=list(consumed["scopes"]),
            resource=consumed.get("resource"),
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> AgentConnectRefreshToken | None:
        raw = await anyio.to_thread.run_sync(
            self.store.get_oauth_record,
            _NS_REFRESH,
            _hash_token(refresh_token),
            utc_now(),
        )
        if raw is None or raw.get("client_id") != client.client_id:
            return None
        return AgentConnectRefreshToken.model_validate(raw)

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: AgentConnectRefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        now = utc_now()
        consumed = await anyio.to_thread.run_sync(
            self.store.consume_oauth_record,
            _NS_REFRESH,
            _hash_token(refresh_token.token),
            now,
        )
        if consumed is None or consumed.get("client_id") != client.client_id:
            raise TokenError(
                error="invalid_grant",
                error_description="Refresh token has already been rotated, revoked, or expired",
            )
        principal = CallerPrincipal.model_validate(consumed["principal"])
        granted_scopes = list(scopes) if scopes else list(consumed["scopes"])
        return await self._issue_token_pair(
            client_id=client.client_id,
            principal=principal,
            scopes=granted_scopes,
            resource=consumed.get("resource"),
        )

    async def _issue_token_pair(
        self,
        *,
        client_id: str,
        principal: CallerPrincipal,
        scopes: list[str],
        resource: str | None,
    ) -> OAuthToken:
        now = utc_now()
        ttl = self.settings.oauth_access_token_ttl_seconds
        jti = f"oa_{secrets.token_hex(16)}"
        access_jwt = issue_access_token(
            self.settings,
            user_id=principal.user_id,
            agent_id=principal.agent_id,
            workspace_id=principal.workspace_id,
            groups=principal.groups,
            scopes=scopes,
            ttl_seconds=ttl,
            jti=jti,
            resource=resource,
            client_id=client_id,
        )

        refresh_raw = f"rt_{secrets.token_urlsafe(32)}"
        refresh_exp = now + timedelta(seconds=self.settings.oauth_refresh_token_ttl_seconds)
        refresh_rec = AgentConnectRefreshToken(
            token=refresh_raw,
            client_id=client_id,
            scopes=scopes,
            expires_at=int(time.time()) + self.settings.oauth_refresh_token_ttl_seconds,
            resource=resource,
            subject=principal.user_id,
            principal=principal.model_dump(),
        )
        await anyio.to_thread.run_sync(
            self.store.put_oauth_record,
            _NS_REFRESH,
            _hash_token(refresh_raw),
            refresh_rec.model_dump(mode="json"),
            refresh_exp,
        )

        return OAuthToken(
            access_token=access_jwt,
            token_type="Bearer",
            expires_in=ttl,
            scope=" ".join(scopes),
            refresh_token=refresh_raw,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        return await verify_bearer_to_access_token(token, self.settings, self.store)

    async def revoke_token(self, token: AccessToken | AgentConnectRefreshToken) -> None:
        if isinstance(token, RefreshToken):
            await anyio.to_thread.run_sync(
                self.store.consume_oauth_record,
                _NS_REFRESH,
                _hash_token(token.token),
            )
            return

        try:
            _, claims = verify_access_token_with_claims(token.token, self.settings)
        except AuthenticationError:
            return
        jti = claims.get("jti")
        exp = claims.get("exp")
        if isinstance(jti, str) and jti:
            exp_dt = (
                utc_now() + timedelta(seconds=max(60, int(exp) - int(time.time())))
                if isinstance(exp, int)
                else utc_now() + timedelta(hours=24)
            )
            await anyio.to_thread.run_sync(
                self.store.put_oauth_record,
                _NS_REVOKED_JTI,
                jti,
                {"revoked": True},
                exp_dt,
            )


def _is_secure_request(request: Request, settings: Settings) -> bool:
    xf_proto = (request.headers.get("x-forwarded-proto") or "").lower()
    return settings.is_public_https() or xf_proto == "https" or request.url.scheme == "https"


def _sso_provider_label(settings: Settings) -> str:
    return {"github": "GitHub", "google": "Google", "oidc": "SSO (OIDC)"}.get(
        settings.sso_provider, "SSO"
    )


def _render_consent_html(
    *,
    tx_id: str,
    tx_data: dict[str, Any],
    csrf_token: str,
    error_message: str | None = None,
    settings: Settings | None = None,
) -> str:
    client_name = html.escape(str(tx_data.get("client_name") or tx_data.get("client_id") or "App"))
    redirect_uri = str(tx_data.get("redirect_uri") or "")
    redirect_host = html.escape(urlparse(redirect_uri).netloc or redirect_uri)
    inferred_label = html.escape(_infer_agent_label(tx_data.get("client_name"), redirect_uri))
    escaped_tx = html.escape(tx_id)
    escaped_csrf = html.escape(csrf_token)
    error_banner = (
        f'<div class="err" role="alert">{html.escape(error_message)}</div>' if error_message else ""
    )

    sso_enabled = bool(settings is not None and settings.is_sso_enabled())
    token_fallback = True if settings is None else settings.sso_allow_token_fallback
    sso_section = ""
    if sso_enabled and settings is not None:
        provider_label = html.escape(_sso_provider_label(settings))
        sso_section = f"""
    <form method="post" action="/oauth/sso/start" style="margin-bottom:14px;">
      <input type="hidden" name="tx" value="{escaped_tx}" />
      <input type="hidden" name="csrf_token" value="{escaped_csrf}" />
      <label for="sso_agent_label">Client Session Label (optional)</label>
      <input
        id="sso_agent_label"
        name="agent_label"
        type="text"
        value="{inferred_label}"
        maxlength="48"
      />
      <div class="actions">
        <button class="approve" type="submit">Continue with {provider_label}</button>
      </div>
    </form>"""

    token_section = ""
    if token_fallback:
        divider = (
            '<p class="divider">— or authorize with a Personal AgentConnect Token —</p>'
            if sso_enabled
            else ""
        )
        token_section = f"""{divider}
    <form method="post" action="/oauth/consent?tx={escaped_tx}">
      <input type="hidden" name="tx" value="{escaped_tx}" />
      <input type="hidden" name="csrf_token" value="{escaped_csrf}" />
      <label for="token">Personal AgentConnect Token</label>
      <input
        id="token"
        name="token"
        type="password"
        autocomplete="off"
        placeholder="eyJ... (from `agentconnect token create`)"
      />
      <label for="agent_label">Client Session Label (optional)</label>
      <input
        id="agent_label"
        name="agent_label"
        type="text"
        value="{inferred_label}"
        maxlength="48"
      />
      <div class="actions">
        <button class="approve" type="submit" name="action" value="approve">Authorize</button>
        <button class="deny" type="submit" name="action" value="deny">Deny</button>
      </div>
    </form>"""
    elif sso_enabled:
        token_section = f"""
    <form method="post" action="/oauth/consent?tx={escaped_tx}">
      <input type="hidden" name="tx" value="{escaped_tx}" />
      <input type="hidden" name="csrf_token" value="{escaped_csrf}" />
      <div class="actions">
        <button class="deny" type="submit" name="action" value="deny">Deny</button>
      </div>
    </form>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Authorize {client_name} · AgentConnect</title>
<style>
  :root {{
    --font-cosmica: 'Cosmica', 'DM Sans', ui-sans-serif, system-ui, -apple-system,
      BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --surface-canvas: #f4f4f5;
    --surface-card: #ffffff;
    --surface-subtle-card: #fafafa;
    --color-cloud: #ececee;
    --color-border-hover: #d4d4d8;
    --color-obsidian: #09090b;
    --color-obsidian-border: #2c2e34;
    --color-graphite: #18181b;
    --color-steel: #52525b;
    --color-fog: #71717a;
    --color-ember: #ff5a00;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: var(--font-cosmica);
    background: var(--surface-canvas);
    color: var(--color-graphite);
    margin: 0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
    -webkit-font-smoothing: antialiased;
  }}
  .card {{
    width: 100%;
    max-width: 500px;
    background: var(--surface-card);
    border: 1px solid var(--color-cloud);
    border-radius: 36px;
    padding: 32px;
  }}
  .eyebrow {{
    display: inline-flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 14px;
  }}
  .pill-ember {{
    background: var(--color-ember);
    color: #ffffff;
    font-size: 11px;
    font-weight: 600;
    padding: 3px 10px;
    border-radius: 12px;
    letter-spacing: 0.01em;
  }}
  h1 {{
    font-size: 24px;
    font-weight: 600;
    letter-spacing: -0.025em;
    margin: 0 0 8px;
    color: var(--color-graphite);
  }}
  p {{
    font-size: 14px;
    color: var(--color-steel);
    line-height: 1.5;
    margin: 0 0 12px;
  }}
  .meta {{
    background: var(--surface-subtle-card);
    border: 1px solid var(--color-cloud);
    border-radius: 24px;
    padding: 16px 18px;
    margin: 16px 0;
    font-size: 13px;
  }}
  .badges {{ display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }}
  .badge {{
    background: var(--color-graphite);
    color: #ffffff;
    padding: 4px 10px;
    border-radius: 12px;
    font-size: 12px;
    font-weight: 600;
  }}
  .meta-note {{
    margin: 10px 0 0;
    font-size: 12px;
    color: var(--color-fog);
  }}
  .divider {{
    text-align: center;
    font-size: 12px;
    color: var(--color-fog);
    margin: 14px 0;
  }}
  label {{
    display: block;
    font-size: 13px;
    color: var(--color-graphite);
    margin: 14px 0 6px;
    font-weight: 600;
  }}
  input[type=password], input[type=text] {{
    width: 100%;
    padding: 11px 14px;
    border-radius: 14px;
    border: 1px solid var(--color-border-hover);
    background: var(--surface-card);
    color: var(--color-graphite);
    font-size: 14px;
    font-family: inherit;
  }}
  input[type=password]:focus, input[type=text]:focus {{
    outline: none;
    border-color: var(--color-graphite);
    box-shadow: 0 0 0 3px rgba(24, 24, 27, 0.08);
  }}
  .actions {{ display: flex; gap: 10px; margin-top: 20px; }}
  button {{
    flex: 1;
    padding: 12px 16px;
    border-radius: 14px;
    font-weight: 600;
    cursor: pointer;
    font-size: 14px;
    font-family: inherit;
  }}
  .approve {{
    background: var(--color-obsidian);
    color: #ffffff;
    border: 1.5px solid var(--color-obsidian-border);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.14);
  }}
  .approve:hover {{ background: var(--color-graphite); }}
  .deny {{
    background: var(--surface-card);
    color: var(--color-graphite);
    border: 1px solid var(--color-border-hover);
  }}
  .deny:hover {{ background: var(--surface-canvas); }}
  .err {{
    background: #fef2f2;
    border: 1px solid #fecaca;
    color: #991b1b;
    padding: 11px 14px;
    border-radius: 16px;
    font-size: 13px;
    margin: 12px 0;
  }}
  code {{
    background: var(--surface-canvas);
    color: var(--color-graphite);
    border: 1px solid var(--color-cloud);
    padding: 2px 8px;
    border-radius: 12px;
    font-size: 12px;
  }}
</style>
</head>
<body>
  <div class="card">
    <div class="eyebrow">
      <span class="pill-ember">OAuth 2.1 + PKCE</span>
    </div>
    <h1>Connect to AgentConnect</h1>
    <p>
      <strong>{client_name}</strong> is requesting read/write access to your
      AgentConnect workspace goals and decisions.
    </p>
    <div class="meta">
      <div><strong>Callback host:</strong> <code>{redirect_host}</code></div>
      <div class="badges">
        <span class="badge">agent:read</span>
        <span class="badge">agent:write</span>
      </div>
      <p class="meta-note">
        Web connectors can never receive <code>human:confirm</code> or <code>admin:*</code> scopes.
      </p>
    </div>
    {error_banner}
    {sso_section}
    {token_section}
  </div>
</body>
</html>"""


def _consent_html_response(
    *,
    tx_id: str,
    tx_data: dict[str, Any],
    secure_cookie: bool,
    status_code: int = 200,
    error_message: str | None = None,
    settings: Settings | None = None,
) -> HTMLResponse:
    csrf_tok = secrets.token_urlsafe(24)
    resp = HTMLResponse(
        _render_consent_html(
            tx_id=tx_id,
            tx_data=tx_data,
            csrf_token=csrf_tok,
            error_message=error_message,
            settings=settings,
        ),
        status_code=status_code,
        headers={"Cache-Control": "no-store"},
    )
    resp.set_cookie(
        _CSRF_COOKIE_NAME,
        csrf_tok,
        max_age=600,
        path="/oauth",
        httponly=True,
        samesite="lax",
        secure=secure_cookie,
    )
    return resp


async def _record_failed_consent_attempt(
    *,
    tx_id: str,
    tx_data: dict[str, Any],
    store: StorageBackend,
    secure_cookie: bool,
    status_code: int,
    error_message: str,
    settings: Settings | None = None,
) -> HTMLResponse:
    """Increment failed consent attempt count and lock out tx after threshold."""
    attempts = int(tx_data.get("failed_attempts", 0)) + 1
    if attempts >= _MAX_CONSENT_ATTEMPTS:
        await anyio.to_thread.run_sync(store.consume_oauth_record, _NS_CONSENT_TX, tx_id)
        resp = HTMLResponse(
            "<html><body><h2>Too many failed authentication attempts. "
            "Restart authorization from your app.</h2></body></html>",
            status_code=429,
            headers={"Cache-Control": "no-store"},
        )
        resp.delete_cookie(_CSRF_COOKIE_NAME, path="/oauth")
        return resp

    updated_tx = {**tx_data, "failed_attempts": attempts}
    raw_exp = tx_data.get("expires_at")
    exp_at = (
        ensure_utc(datetime.fromisoformat(str(raw_exp)))
        if raw_exp
        else utc_now() + timedelta(minutes=10)
    )
    await anyio.to_thread.run_sync(
        store.put_oauth_record, _NS_CONSENT_TX, tx_id, updated_tx, exp_at
    )
    remaining = _MAX_CONSENT_ATTEMPTS - attempts
    return _consent_html_response(
        tx_id=tx_id,
        tx_data=updated_tx,
        secure_cookie=secure_cookie,
        status_code=status_code,
        error_message=f"{error_message} ({remaining} attempt(s) remaining)",
        settings=settings,
    )


async def _load_csrf_verified_tx(
    request: Request,
    form: Any,
    store: StorageBackend,
    now: datetime,
) -> tuple[str, dict[str, Any]] | HTMLResponse:
    tx_id = str(form.get("tx") or "").strip()
    csrf_form = str(form.get("csrf_token") or "")
    csrf_cookie = str(request.cookies.get(_CSRF_COOKIE_NAME) or "")
    if not csrf_form or not csrf_cookie or not hmac.compare_digest(csrf_form, csrf_cookie):
        return HTMLResponse(
            "<html><body><h2>CSRF verification failed.</h2></body></html>",
            status_code=403,
            headers={"Cache-Control": "no-store"},
        )
    tx_data = (
        await anyio.to_thread.run_sync(store.get_oauth_record, _NS_CONSENT_TX, tx_id, now)
        if tx_id
        else None
    )
    if tx_data is None:
        return HTMLResponse(
            "<html><body><h2>Authorization session expired or invalid.</h2></body></html>",
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )
    return tx_id, tx_data


async def _finalize_consent_authorization(
    *,
    tx_id: str,
    caller: CallerPrincipal,
    granted_scopes: list[str],
    raw_label: str,
    auth_method: str,
    store: StorageBackend,
    now: datetime,
) -> Response:
    consumed_tx = await anyio.to_thread.run_sync(
        store.consume_oauth_record, _NS_CONSENT_TX, tx_id, now
    )
    if consumed_tx is None:
        return HTMLResponse(
            "<html><body><h2>Authorization session already used or expired.</h2></body></html>",
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )

    redirect_uri = str(consumed_tx["redirect_uri"])
    state = consumed_tx.get("state")
    clean_label = _AGENT_LABEL_RE.sub("-", raw_label.strip().lower()).strip("-")[:48]
    agent_id = clean_label or _infer_agent_label(consumed_tx.get("client_name"), redirect_uri)
    oauth_principal = CallerPrincipal(
        user_id=caller.user_id,
        agent_id=agent_id,
        workspace_id=caller.workspace_id,
        groups=caller.groups,
        scopes=granted_scopes,
        auth_method=auth_method,
    )

    code = f"ac_{secrets.token_urlsafe(32)}"
    code_exp = now + timedelta(minutes=5)
    auth_code = AgentConnectAuthCode(
        code=code,
        scopes=granted_scopes,
        expires_at=time.time() + 300.0,
        client_id=str(consumed_tx["client_id"]),
        code_challenge=str(consumed_tx["code_challenge"]),
        redirect_uri=AnyUrl(redirect_uri),
        redirect_uri_provided_explicitly=bool(
            consumed_tx.get("redirect_uri_provided_explicitly", True)
        ),
        resource=consumed_tx.get("resource"),
        subject=caller.user_id,
        principal=oauth_principal.model_dump(),
    )
    await anyio.to_thread.run_sync(
        store.put_oauth_record,
        _NS_AUTH_CODE,
        _hash_token(code),
        auth_code.model_dump(mode="json"),
        code_exp,
    )

    success_url = construct_redirect_uri(
        redirect_uri,
        code=code,
        **(({"state": str(state)}) if state is not None else {}),
    )
    ok_resp = RedirectResponse(
        url=success_url, status_code=302, headers={"Cache-Control": "no-store"}
    )
    ok_resp.delete_cookie(_CSRF_COOKIE_NAME, path="/oauth")
    return ok_resp


async def handle_consent_request(
    request: Request,
    settings: Settings,
    store: StorageBackend,
) -> Response:
    """Render (GET) or complete (POST) the CSRF-protected OAuth 2.1 authorization consent UI."""
    now = utc_now()
    secure_cookie = _is_secure_request(request, settings)

    if request.method == "GET":
        tx_id = (request.query_params.get("tx") or "").strip()
        tx_data = (
            await anyio.to_thread.run_sync(store.get_oauth_record, _NS_CONSENT_TX, tx_id, now)
            if tx_id
            else None
        )
        if tx_data is None:
            return HTMLResponse(
                "<html><body><h2>Authorization session expired or invalid.</h2></body></html>",
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        return _consent_html_response(
            tx_id=tx_id,
            tx_data=tx_data,
            secure_cookie=secure_cookie,
            settings=settings,
        )

    form = await request.form()
    loaded = await _load_csrf_verified_tx(request, form, store, now)
    if isinstance(loaded, HTMLResponse):
        return loaded
    tx_id, tx_data = loaded

    action = str(form.get("action") or "approve").strip().lower()
    redirect_uri = str(tx_data["redirect_uri"])
    state = tx_data.get("state")

    if action == "deny":
        consumed = await anyio.to_thread.run_sync(
            store.consume_oauth_record, _NS_CONSENT_TX, tx_id, now
        )
        if consumed is None:
            return HTMLResponse(
                "<html><body><h2>Authorization session already used.</h2></body></html>",
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )
        deny_url = construct_redirect_uri(
            redirect_uri,
            error="access_denied",
            error_description="User denied authorization",
            **(({"state": str(state)}) if state is not None else {}),
        )
        resp = RedirectResponse(
            url=deny_url, status_code=302, headers={"Cache-Control": "no-store"}
        )
        resp.delete_cookie(_CSRF_COOKIE_NAME, path="/oauth")
        return resp

    if not settings.sso_allow_token_fallback and settings.is_sso_enabled():
        return HTMLResponse(
            "<html><body><h2>Token login is disabled; sign in with SSO.</h2></body></html>",
            status_code=403,
            headers={"Cache-Control": "no-store"},
        )

    submitted_token = re.sub(r"\s+", "", str(form.get("token") or "")).strip("\"'")
    try:
        caller, _ = verify_access_token_with_claims(submitted_token, settings)
    except AuthenticationError as exc:
        return await _record_failed_consent_attempt(
            tx_id=tx_id,
            tx_data=tx_data,
            store=store,
            secure_cookie=secure_cookie,
            status_code=401,
            error_message=f"Authentication failed: {exc}",
            settings=settings,
        )

    granted_scopes = _compute_agent_scopes(caller, tx_data.get("scopes"))
    if not granted_scopes or "agent:read" not in granted_scopes:
        return await _record_failed_consent_attempt(
            tx_id=tx_id,
            tx_data=tx_data,
            store=store,
            secure_cookie=secure_cookie,
            status_code=403,
            error_message="Token must include agent:read scope.",
            settings=settings,
        )

    return await _finalize_consent_authorization(
        tx_id=tx_id,
        caller=caller,
        granted_scopes=granted_scopes,
        raw_label=str(form.get("agent_label") or ""),
        auth_method="oauth_pkce",
        store=store,
        now=now,
    )


def _request_public_base(request: Request, settings: Settings) -> str:
    if settings.public_url:
        return settings.public_url.rstrip("/")
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "http").split(",")[0]
    host = request.headers.get("x-forwarded-host") or request.headers.get("host")
    if host:
        return f"{proto.strip()}://{host.split(',')[0].strip()}"
    return str(request.base_url).rstrip("/")


async def _resolve_sso_endpoints(settings: Settings, client: httpx.AsyncClient) -> dict[str, str]:
    if settings.sso_provider == "github":
        return {
            "authorize_url": settings.sso_authorize_url
            or "https://github.com/login/oauth/authorize",
            "token_url": settings.sso_token_url or "https://github.com/login/oauth/access_token",
            "userinfo_url": settings.sso_userinfo_url or "https://api.github.com/user",
            "scope": "read:user user:email",
            "jwks_uri": "",
            "issuer": "",
        }
    if settings.sso_provider == "google":
        return {
            "authorize_url": settings.sso_authorize_url
            or "https://accounts.google.com/o/oauth2/v2/auth",
            "token_url": settings.sso_token_url or "https://oauth2.googleapis.com/token",
            "userinfo_url": settings.sso_userinfo_url
            or "https://openidconnect.googleapis.com/v1/userinfo",
            "scope": "openid email profile",
            "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
            "issuer": "https://accounts.google.com",
        }
    if settings.sso_authorize_url and settings.sso_token_url and settings.sso_userinfo_url:
        return {
            "authorize_url": settings.sso_authorize_url,
            "token_url": settings.sso_token_url,
            "userinfo_url": settings.sso_userinfo_url,
            "scope": "openid email profile",
            "jwks_uri": "",
            "issuer": settings.sso_issuer_url,
        }
    disc_resp = await client.get(f"{settings.sso_issuer_url}/.well-known/openid-configuration")
    disc_resp.raise_for_status()
    doc = disc_resp.json()
    return {
        "authorize_url": settings.sso_authorize_url or str(doc["authorization_endpoint"]),
        "token_url": settings.sso_token_url or str(doc["token_endpoint"]),
        "userinfo_url": settings.sso_userinfo_url or str(doc["userinfo_endpoint"]),
        "scope": "openid email profile",
        "jwks_uri": str(doc.get("jwks_uri") or ""),
        "issuer": str(doc.get("issuer") or settings.sso_issuer_url),
    }


async def _verify_oidc_id_token(
    id_token: str,
    *,
    client: httpx.AsyncClient,
    endpoints: dict[str, str],
    settings: Settings,
    expected_nonce: str | None,
) -> dict[str, Any]:
    jwks_uri = endpoints.get("jwks_uri") or ""
    if not jwks_uri and settings.sso_issuer_url:
        disc_resp = await client.get(f"{settings.sso_issuer_url}/.well-known/openid-configuration")
        disc_resp.raise_for_status()
        doc = disc_resp.json()
        jwks_uri = str(doc.get("jwks_uri") or "")
        if doc.get("issuer") and not endpoints.get("issuer"):
            endpoints["issuer"] = str(doc["issuer"])
    if not jwks_uri:
        raise ValueError("OIDC id_token present but provider jwks_uri is unknown")
    jwks_resp = await client.get(jwks_uri)
    jwks_resp.raise_for_status()
    jwks_data = jwks_resp.json()
    keys = jwks_data.get("keys") if isinstance(jwks_data, dict) else None
    if not isinstance(keys, list) or not keys:
        raise ValueError("Empty JWKS key set from OIDC provider")

    hdr = pyjwt.get_unverified_header(id_token)
    alg = str(hdr.get("alg") or "")
    if alg not in {"RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"}:
        raise ValueError(f"Unsupported OIDC id_token algorithm: {alg}")
    kid = hdr.get("kid")
    matching = [k for k in keys if not kid or k.get("kid") == kid]
    jwk_dict = matching[0] if matching else keys[0]
    signing_key = pyjwt.PyJWK.from_dict(jwk_dict).key
    decode_kwargs: dict[str, Any] = {
        "algorithms": [alg],
        "audience": settings.sso_client_id.strip(),
        "options": {"require": ["exp", "sub"]},
    }
    if endpoints.get("issuer"):
        decode_kwargs["issuer"] = endpoints["issuer"]
    decoded: dict[str, Any] = pyjwt.decode(id_token, signing_key, **decode_kwargs)
    if expected_nonce:
        tok_nonce = str(decoded.get("nonce") or "")
        if not tok_nonce or not hmac.compare_digest(tok_nonce, expected_nonce):
            raise ValueError("OIDC id_token nonce mismatch")
    return decoded


def _is_sso_identity_allowed(
    settings: Settings,
    *,
    identifiers: set[str],
    verified_emails: list[str],
) -> bool:
    allowed_users = settings.parsed_sso_allowed_users()
    allowed_domains = settings.parsed_sso_allowed_domains()
    if not allowed_users and not allowed_domains:
        return settings.sso_allow_any_user
    if allowed_users and (
        identifiers & allowed_users or any(e in allowed_users for e in verified_emails)
    ):
        return True
    if allowed_domains:
        for email in verified_emails:
            if "@" in email and email.rsplit("@", 1)[1].lower() in allowed_domains:
                return True
    return False


async def handle_sso_start(
    request: Request,
    settings: Settings,
    store: StorageBackend,
    *,
    http_client_factory: Callable[[], httpx.AsyncClient] | None = None,
) -> Response:
    """Start upstream GitHub/Google/OIDC PKCE authorization for a pending consent transaction."""
    if not settings.is_sso_enabled():
        return HTMLResponse(
            "<html><body><h2>Browser SSO is not configured on this server.</h2></body></html>",
            status_code=404,
            headers={"Cache-Control": "no-store"},
        )
    now = utc_now()
    form = await request.form()
    loaded = await _load_csrf_verified_tx(request, form, store, now)
    if isinstance(loaded, HTMLResponse):
        return loaded
    tx_id, _tx_data = loaded

    factory = http_client_factory or (lambda: httpx.AsyncClient(timeout=10.0))
    try:
        async with factory() as client:
            endpoints = await _resolve_sso_endpoints(settings, client)
    except Exception:  # noqa: BLE001
        logger.exception('{"event":"sso_discovery_failed"}')
        return HTMLResponse(
            "<html><body><h2>Unable to reach upstream SSO discovery endpoint.</h2></body></html>",
            status_code=502,
            headers={"Cache-Control": "no-store"},
        )

    sso_state = secrets.token_urlsafe(24)
    oidc_nonce = secrets.token_urlsafe(24)
    code_verifier = secrets.token_urlsafe(48)
    code_challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    callback_url = f"{_request_public_base(request, settings)}/oauth/sso/callback"
    await anyio.to_thread.run_sync(
        store.put_oauth_record,
        _NS_SSO_TX,
        _hash_token(sso_state),
        {
            "mode": "oauth",
            "tx_id": tx_id,
            "agent_label": str(form.get("agent_label") or ""),
            "code_verifier": code_verifier,
            "oidc_nonce": oidc_nonce,
            "callback_url": callback_url,
        },
        now + timedelta(minutes=10),
    )

    extra_params: dict[str, str] = {}
    if settings.sso_provider in {"google", "oidc"}:
        extra_params["nonce"] = oidc_nonce
    authorize_redirect = construct_redirect_uri(
        endpoints["authorize_url"],
        client_id=settings.sso_client_id.strip(),
        redirect_uri=callback_url,
        response_type="code",
        scope=endpoints["scope"],
        state=sso_state,
        code_challenge=code_challenge,
        code_challenge_method="S256",
        **extra_params,
    )
    return RedirectResponse(
        url=authorize_redirect, status_code=302, headers={"Cache-Control": "no-store"}
    )


async def handle_dashboard_sso_login(
    request: Request,
    settings: Settings,
    store: StorageBackend,
    *,
    http_client_factory: Callable[[], httpx.AsyncClient] | None = None,
) -> Response:
    """Start upstream PKCE SSO login that sets an HttpOnly session cookie for Web Dashboard."""
    if not settings.is_sso_enabled() or not settings.sso_enable_dashboard_cookie:
        return HTMLResponse(
            "<html><body><h2>Dashboard SSO login is not enabled.</h2></body></html>",
            status_code=404,
            headers={"Cache-Control": "no-store"},
        )
    factory = http_client_factory or (lambda: httpx.AsyncClient(timeout=10.0))
    try:
        async with factory() as client:
            endpoints = await _resolve_sso_endpoints(settings, client)
    except Exception:  # noqa: BLE001
        logger.exception('{"event":"dashboard_sso_discovery_failed"}')
        return HTMLResponse(
            "<html><body><h2>Unable to reach upstream SSO discovery endpoint.</h2></body></html>",
            status_code=502,
            headers={"Cache-Control": "no-store"},
        )

    now = utc_now()
    sso_state = secrets.token_urlsafe(24)
    oidc_nonce = secrets.token_urlsafe(24)
    code_verifier = secrets.token_urlsafe(48)
    code_challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    callback_url = f"{_request_public_base(request, settings)}/oauth/sso/callback"
    await anyio.to_thread.run_sync(
        store.put_oauth_record,
        _NS_SSO_TX,
        _hash_token(sso_state),
        {
            "mode": "dashboard",
            "code_verifier": code_verifier,
            "oidc_nonce": oidc_nonce,
            "callback_url": callback_url,
        },
        now + timedelta(minutes=10),
    )
    extra_params: dict[str, str] = {}
    if settings.sso_provider in {"google", "oidc"}:
        extra_params["nonce"] = oidc_nonce
    authorize_redirect = construct_redirect_uri(
        endpoints["authorize_url"],
        client_id=settings.sso_client_id.strip(),
        redirect_uri=callback_url,
        response_type="code",
        scope=endpoints["scope"],
        state=sso_state,
        code_challenge=code_challenge,
        code_challenge_method="S256",
        **extra_params,
    )
    return RedirectResponse(
        url=authorize_redirect, status_code=302, headers={"Cache-Control": "no-store"}
    )


async def handle_sso_callback(
    request: Request,
    settings: Settings,
    store: StorageBackend,
    *,
    http_client_factory: Callable[[], httpx.AsyncClient] | None = None,
) -> Response:
    """Validate single-use SSO callback, enforce allowlist, and issue AgentConnect auth code."""
    if not settings.is_sso_enabled():
        return HTMLResponse(
            "<html><body><h2>Browser SSO is not configured on this server.</h2></body></html>",
            status_code=404,
            headers={"Cache-Control": "no-store"},
        )
    if request.query_params.get("error"):
        err_desc = html.escape(
            str(request.query_params.get("error_description") or request.query_params["error"])
        )
        return HTMLResponse(
            f"<html><body><h2>SSO authorization failed: {err_desc}</h2></body></html>",
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )

    code = (request.query_params.get("code") or "").strip()
    sso_state = (request.query_params.get("state") or "").strip()
    if not code or not sso_state:
        return HTMLResponse(
            "<html><body><h2>Missing SSO authorization code or state.</h2></body></html>",
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )

    now = utc_now()
    sso_tx = await anyio.to_thread.run_sync(
        store.consume_oauth_record, _NS_SSO_TX, _hash_token(sso_state), now
    )
    if sso_tx is None:
        return HTMLResponse(
            "<html><body><h2>SSO state expired, invalid, or already used.</h2></body></html>",
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )

    factory = http_client_factory or (lambda: httpx.AsyncClient(timeout=10.0))
    try:
        async with factory() as client:
            endpoints = await _resolve_sso_endpoints(settings, client)
            tok_resp = await client.post(
                endpoints["token_url"],
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": str(sso_tx["callback_url"]),
                    "client_id": settings.sso_client_id.strip(),
                    "client_secret": settings.sso_client_secret.strip(),
                    "code_verifier": str(sso_tx["code_verifier"]),
                },
                headers={"Accept": "application/json"},
            )
            tok_resp.raise_for_status()
            tok_json = tok_resp.json()
            access_tok = str(tok_json.get("access_token") or "")
            if not access_tok:
                raise ValueError("Missing access_token in upstream SSO response")

            id_claims: dict[str, Any] = {}
            raw_id_tok = tok_json.get("id_token")
            if isinstance(raw_id_tok, str) and raw_id_tok.strip():
                id_claims = await _verify_oidc_id_token(
                    raw_id_tok.strip(),
                    client=client,
                    endpoints=endpoints,
                    settings=settings,
                    expected_nonce=str(sso_tx.get("oidc_nonce") or "") or None,
                )

            auth_headers = {"Authorization": f"Bearer {access_tok}", "Accept": "application/json"}
            info_resp = await client.get(endpoints["userinfo_url"], headers=auth_headers)
            info_resp.raise_for_status()
            profile: dict[str, Any] = info_resp.json()
            for claim_k in ("sub", "email", "email_verified", "preferred_username"):
                if claim_k in id_claims and claim_k not in profile:
                    profile[claim_k] = id_claims[claim_k]

            verified_emails: list[str] = []
            if settings.sso_provider == "github":
                email_resp = await client.get(
                    "https://api.github.com/user/emails", headers=auth_headers
                )
                if email_resp.status_code == 200:
                    email_items = email_resp.json()
                    if isinstance(email_items, list):
                        for item in sorted(email_items, key=lambda x: not bool(x.get("primary"))):
                            if item.get("verified") and item.get("email"):
                                verified_emails.append(str(item["email"]).strip().lower())
            raw_email = str(profile.get("email") or "").strip().lower()
            if raw_email and (
                settings.sso_provider != "github" and bool(profile.get("email_verified"))
            ):
                if raw_email not in verified_emails:
                    verified_emails.append(raw_email)
    except Exception:  # noqa: BLE001
        logger.exception('{"event":"sso_callback_exchange_failed"}')
        return HTMLResponse(
            "<html><body><h2>Upstream SSO token verification failed.</h2></body></html>",
            status_code=502,
            headers={"Cache-Control": "no-store"},
        )

    identifiers: set[str] = set()
    for key in ("login", "preferred_username", "sub", "email"):
        val = str(profile.get(key) or "").strip().lower()
        if val:
            identifiers.add(val)

    if not _is_sso_identity_allowed(
        settings, identifiers=identifiers, verified_emails=verified_emails
    ):
        resp = HTMLResponse(
            "<html><body><h2>Your SSO identity is not authorized "
            "for this workspace.</h2></body></html>",
            status_code=403,
            headers={"Cache-Control": "no-store"},
        )
        resp.delete_cookie(_CSRF_COOKIE_NAME, path="/oauth")
        return resp

    raw_uid = (
        str(profile.get("login") or "").strip()
        or str(profile.get("preferred_username") or "").strip()
        or (verified_emails[0] if verified_emails else "")
        or str(profile.get("email") or "").strip()
        or str(profile.get("sub") or "").strip()
    )
    user_id = _USER_ID_RE.sub("-", raw_uid.lower()).strip("-")[:64]
    if not user_id:
        return HTMLResponse(
            "<html><body><h2>Upstream SSO profile lacked a usable "
            "user identifier.</h2></body></html>",
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )

    if sso_tx.get("mode") == "dashboard":
        if not settings.sso_enable_dashboard_cookie:
            return HTMLResponse(
                "<html><body><h2>Dashboard SSO session is disabled.</h2></body></html>",
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )
        dash_scopes = ["agent:read", "agent:write"]
        if settings.sso_dashboard_grant_human_confirm:
            dash_scopes.append("human:confirm")
        session_jwt = issue_access_token(
            settings,
            user_id=user_id,
            agent_id="human-dashboard",
            workspace_id=settings.workspace_id,
            groups=settings.parsed_sso_default_groups(),
            scopes=dash_scopes,
            ttl_seconds=43_200,
            jti=f"dash_{secrets.token_hex(16)}",
        )
        dash_resp = RedirectResponse(
            url="/", status_code=302, headers={"Cache-Control": "no-store"}
        )
        dash_resp.set_cookie(
            DASHBOARD_COOKIE_NAME,
            session_jwt,
            max_age=43_200,
            path="/",
            httponly=True,
            samesite="lax",
            secure=_is_secure_request(request, settings),
        )
        return dash_resp

    tx_id = str(sso_tx["tx_id"])
    tx_data = await anyio.to_thread.run_sync(store.get_oauth_record, _NS_CONSENT_TX, tx_id, now)
    if tx_data is None:
        return HTMLResponse(
            "<html><body><h2>Authorization session expired or invalid.</h2></body></html>",
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )

    sso_caller = CallerPrincipal(
        user_id=user_id,
        agent_id=f"sso-{settings.sso_provider}-{user_id}",
        workspace_id=settings.workspace_id,
        groups=settings.parsed_sso_default_groups(),
        scopes=["agent:read", "agent:write"],
        auth_method=f"sso_{settings.sso_provider}",
    )
    granted_scopes = _compute_agent_scopes(sso_caller, tx_data.get("scopes"))
    return await _finalize_consent_authorization(
        tx_id=tx_id,
        caller=sso_caller,
        granted_scopes=granted_scopes or ["agent:read", "agent:write"],
        raw_label=str(sso_tx.get("agent_label") or ""),
        auth_method=f"sso_{settings.sso_provider}",
        store=store,
        now=now,
    )
