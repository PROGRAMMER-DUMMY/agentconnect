"""MCP OAuth 2.1 Authorization Server provider, PKCE flow, DCR, and CSRF-guarded consent UI."""

from __future__ import annotations

import hashlib
import hmac
import html
import logging
import re
import secrets
import time
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import anyio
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
_NS_AUTH_CODE = "oauth_code"
_NS_REFRESH = "oauth_refresh"
_NS_REVOKED_JTI = "oauth_revoked_jti"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_AGENT_DELEGABLE_SCOPES = ("agent:read", "agent:write")
_CSRF_COOKIE_NAME = "ac_oauth_csrf"
_MAX_CONSENT_ATTEMPTS = 5
_AGENT_LABEL_RE = re.compile(r"[^a-zA-Z0-9._-]+")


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
    if "claude." in host:
        return "claude-web"
    if "googleusercontent.com" in host or "gemini.google.com" in host or "google." in host:
        return "gemini-web"
    if "chatgpt.com" in host or "openai.com" in host:
        return "chatgpt-web"
    if client_name:
        slug = _AGENT_LABEL_RE.sub("-", client_name.strip().lower()).strip("-")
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


def _render_consent_html(
    *,
    tx_id: str,
    tx_data: dict[str, Any],
    csrf_token: str,
    error_message: str | None = None,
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

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Authorize {client_name} · AgentConnect</title>
<style>
  body {{ font-family: system-ui,-apple-system,sans-serif; background:#0b1020; color:#e5e7eb;
         margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         padding:16px; }}
  .card {{ width:100%; max-width:480px; background:#121933; border:1px solid #263159;
           border-radius:12px; padding:24px; box-sizing:border-box; }}
  h1 {{ font-size:1.25rem; margin:0 0 8px; color:#f9fafb; }}
  p {{ font-size:0.9rem; color:#cbd5e1; line-height:1.45; }}
  .meta {{ background:#0d1428; border:1px solid #233054; border-radius:8px; padding:12px;
           margin:14px 0; font-size:0.85rem; }}
  .badges {{ display:flex; gap:8px; flex-wrap:wrap; margin-top:8px; }}
  .badge {{ background:#1d284d; color:#93c5fd; padding:3px 9px; border-radius:999px;
            font-size:0.78rem; }}
  label {{ display:block; font-size:0.85rem; color:#cbd5e1; margin:12px 0 6px; font-weight:600; }}
  input[type=password], input[type=text] {{ width:100%; box-sizing:border-box; padding:10px 12px;
           border-radius:8px; border:1px solid #334155; background:#090e1a; color:#f8fafc;
           font-size:0.9rem; }}
  .actions {{ display:flex; gap:10px; margin-top:18px; }}
  button {{ flex:1; padding:10px 14px; border-radius:8px; border:0; font-weight:600;
            cursor:pointer; font-size:0.9rem; }}
  .approve {{ background:#2563eb; color:#fff; }}
  .deny {{ background:#1f2937; color:#cbd5e1; border:1px solid #374151; }}
  .err {{ background:#450a0a; border:1px solid #991b1b; color:#fecaca; padding:10px 12px;
          border-radius:8px; font-size:0.85rem; margin:12px 0; }}
  code {{ background:#090e1a; padding:2px 6px; border-radius:4px; color:#93c5fd; }}
</style>
</head>
<body>
  <div class="card">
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
      <p style="margin:8px 0 0;font-size:0.8rem;color:#94a3b8;">
        Web connectors can never receive <code>human:confirm</code> or <code>admin:*</code> scopes.
      </p>
    </div>
    {error_banner}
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
    </form>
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
) -> HTMLResponse:
    csrf_tok = secrets.token_urlsafe(24)
    resp = HTMLResponse(
        _render_consent_html(
            tx_id=tx_id,
            tx_data=tx_data,
            csrf_token=csrf_tok,
            error_message=error_message,
        ),
        status_code=status_code,
        headers={"Cache-Control": "no-store"},
    )
    resp.set_cookie(
        _CSRF_COOKIE_NAME,
        csrf_tok,
        max_age=600,
        path="/oauth/consent",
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
        resp.delete_cookie(_CSRF_COOKIE_NAME, path="/oauth/consent")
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
    )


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
        return _consent_html_response(tx_id=tx_id, tx_data=tx_data, secure_cookie=secure_cookie)

    form = await request.form()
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
        resp.delete_cookie(_CSRF_COOKIE_NAME, path="/oauth/consent")
        return resp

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
        )

    consumed_tx = await anyio.to_thread.run_sync(
        store.consume_oauth_record, _NS_CONSENT_TX, tx_id, now
    )
    if consumed_tx is None:
        return HTMLResponse(
            "<html><body><h2>Authorization session already used or expired.</h2></body></html>",
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )

    raw_label = str(form.get("agent_label") or "").strip()
    clean_label = _AGENT_LABEL_RE.sub("-", raw_label.lower()).strip("-")[:48]
    agent_id = clean_label or _infer_agent_label(consumed_tx.get("client_name"), redirect_uri)
    oauth_principal = CallerPrincipal(
        user_id=caller.user_id,
        agent_id=agent_id,
        workspace_id=caller.workspace_id,
        groups=caller.groups,
        scopes=granted_scopes,
        auth_method="oauth_pkce",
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
    ok_resp.delete_cookie(_CSRF_COOKIE_NAME, path="/oauth/consent")
    return ok_resp
