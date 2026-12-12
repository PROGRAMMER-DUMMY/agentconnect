"""OAuth 2.1, PKCE, Dynamic Client Registration, CORS, and Web Connector E2E tests."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import html
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import httpx2
import pytest
import uvicorn
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.server.mcpserver.exceptions import ToolError
from starlette.testclient import TestClient
from typer.testing import CliRunner

from agentconnect.cli.main import app as cli_app
from agentconnect.config import Settings
from agentconnect.models import utc_now
from agentconnect.security.auth import AuthenticationError, issue_access_token, verify_access_token
from agentconnect.security.oauth_provider import (
    handle_sso_callback,
)
from agentconnect.server.mcp_app import (
    _REQUEST_HEADERS_CTX,
    _build_transport_security,
    _host_matches_pattern,
    create_http_app,
    create_mcp_server,
)
from agentconnect.storage.sqlite_store import SQLiteStore


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def _live_oauth_hub(tmp_path: Path) -> Iterator[tuple[str, Settings]]:
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    cfg = Settings(
        workspace_id="acme",
        sqlite_path=tmp_path / "oauth_hub.db",
        auth_mode="token",
        secret_key="oauth-e2e-secret-key-at-least-32-bytes!",
        host="127.0.0.1",
        port=port,
        public_url=base_url,
        oauth_enabled=True,
        require_preflight_token=True,
        rate_limit_rpm=300,
    )
    app = create_http_app(cfg, stateless_http=True, start_background_worker=False)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            r = httpx.get(f"{base_url}/healthz", timeout=1.0)
            if r.status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError("Live OAuth hub failed to start")

    try:
        yield base_url, cfg
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def _pkce_pair() -> tuple[str, str]:
    verifier = "verifier-" + base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def test_public_url_config_and_transport_security_guards(tmp_path: Path) -> None:
    secret = "config-guard-secret-key-at-least-32b!"
    with pytest.raises(ValueError, match="forwarded_allow_ips"):
        Settings(forwarded_allow_ips="127.0.0.1, *")
    with pytest.raises(ValueError, match="https://"):
        Settings(
            sqlite_path=tmp_path / "c1.db",
            secret_key=secret,
            public_url="http://hub.example.com",
        )

    with pytest.raises(ValueError, match="credentials"):
        Settings(
            sqlite_path=tmp_path / "c2.db",
            secret_key=secret,
            public_url="https://user:pass@hub.example.com",
        )

    dev_public = Settings(
        sqlite_path=tmp_path / "c3.db",
        auth_mode="dev",
        secret_key=secret,
        public_url="https://tunnel.example.com",
    )
    with pytest.raises(RuntimeError, match="auth_mode='dev'"):
        dev_public.ensure_safe_network_bind()

    prod = Settings(
        sqlite_path=tmp_path / "c4.db",
        auth_mode="token",
        secret_key=secret,
        public_url="https://my-hub.trycloudflare.com/",
    )
    assert prod.public_url == "https://my-hub.trycloudflare.com"
    assert prod.effective_dashboard_base_url() == "https://my-hub.trycloudflare.com"
    ts = _build_transport_security(prod)
    assert ts.enable_dns_rebinding_protection is True
    assert "my-hub.trycloudflare.com" in ts.allowed_hosts
    assert "127.0.0.1:*" in ts.allowed_hosts
    assert "https://claude.ai" in ts.allowed_origins
    assert "https://gemini.google.com" in ts.allowed_origins

    assert _host_matches_pattern("abc-123.trycloudflare.com", "*.trycloudflare.com")
    assert _host_matches_pattern("abc-123.trycloudflare.com:443", "*.trycloudflare.com")
    assert not _host_matches_pattern("evil.trycloudflare.com:notaport", "*.trycloudflare.com")
    assert not _host_matches_pattern("trycloudflare.com", "*.trycloudflare.com")


@pytest.mark.parametrize("malformed", ["signature", "subject"])
async def test_malformed_bearer_token_returns_401(malformed: str) -> None:
    cfg = Settings(secret_key="test-malformed-secret-at-least-32-bytes")
    token = "a.b.\xe9" if malformed == "signature" else issue_access_token(cfg, user_id="a" * 65)
    with pytest.raises(AuthenticationError):
        verify_access_token(token, cfg)

    with closing(SQLiteStore(":memory:")) as store:
        app = create_http_app(cfg, store, start_background_worker=False)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
            headers = {"Authorization": f"Bearer {token}".encode("latin1")}
            assert (await client.get("/api/v1/goals", headers=headers)).status_code == 401


@pytest.mark.parametrize("source", ["consent", "header", "stdio"])
async def test_revoked_token_rejected_at_consent_and_mcp_fallbacks(
    source: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = Settings(secret_key="test-revocation-secret-at-least-32-bytes")
    token = issue_access_token(cfg, user_id="alex", jti="revoked")
    with closing(SQLiteStore(":memory:")) as store:
        store.init_schema()
        store.put_oauth_record("oauth_revoked_jti", "revoked", {"revoked": True})
        if source == "consent":
            tx = {
                "client_id": "client",
                "redirect_uri": "https://example.org/callback",
                "code_challenge": _pkce_pair()[1],
            }
            store.put_oauth_record("oauth_consent_tx", "tx", tx)
            app = create_http_app(cfg, store, start_background_worker=False)
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://localhost"
            ) as client:
                await client.get("/oauth/consent?tx=tx")
                form = {"tx": "tx", "csrf_token": client.cookies["ac_oauth_csrf"], "token": token}
                response = await client.post("/oauth/consent", data=form)
                assert response.status_code == 401
                assert "revoked" in response.text
            return

        mcp, _ = create_mcp_server(cfg, store, start_background_worker=False)
        if source == "stdio":
            monkeypatch.setenv("AGENTCONNECT_TOKEN", token)
        headers = {"authorization": f"Bearer {token}"} if source == "header" else None
        marker = _REQUEST_HEADERS_CTX.set(headers)
        try:
            with pytest.raises(ToolError, match="revoked"):
                await mcp.call_tool("check_goals", {})
        finally:
            _REQUEST_HEADERS_CTX.reset(marker)


def test_oauth_21_pkce_dcr_end_to_end_and_mcp_tool_call(tmp_path: Path) -> None:
    verifier, challenge = _pkce_pair()
    redirect_uri = "https://claude.ai/api/mcp/auth_callback"

    with _live_oauth_hub(tmp_path) as (base_url, cfg):
        # 1. CORS preflight & 401 WWW-Authenticate resource_metadata discovery on /mcp
        preflight = httpx.options(f"{base_url}/mcp", timeout=5.0)
        assert preflight.status_code == 204
        assert preflight.headers.get("access-control-allow-origin") == "*"
        assert (
            "mcp-session-id" in preflight.headers.get("access-control-expose-headers", "").lower()
        )

        unauth = httpx.post(
            f"{base_url}/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            timeout=5.0,
        )
        assert unauth.status_code == 401
        assert "resource_metadata=" in unauth.headers.get("www-authenticate", "")

        # 2. Protected resource & OAuth authorization server metadata routes
        pr_mcp = httpx.get(f"{base_url}/.well-known/oauth-protected-resource/mcp", timeout=5.0)
        pr_root = httpx.get(f"{base_url}/.well-known/oauth-protected-resource", timeout=5.0)
        assert pr_mcp.status_code == 200
        assert pr_root.status_code == 200
        assert pr_mcp.json()["resource"] == f"{base_url}/mcp"
        assert pr_root.json()["authorization_servers"] == [base_url]

        as_meta = httpx.get(f"{base_url}/.well-known/oauth-authorization-server", timeout=5.0)
        oidc_meta = httpx.get(f"{base_url}/.well-known/openid-configuration", timeout=5.0)
        assert as_meta.status_code == 200
        assert oidc_meta.status_code == 200
        assert as_meta.json()["code_challenge_methods_supported"] == ["S256"]
        assert as_meta.json()["registration_endpoint"] == f"{base_url}/register"
        for metadata in (pr_mcp, pr_root, as_meta, oidc_meta):
            assert metadata.json().get("scopes_supported") == ["agent:read", "agent:write"], (
                metadata.url
            )

        # 3. Dynamic Client Registration rejects unsafe redirect URIs, accepts valid web callbacks
        bad_reg = httpx.post(
            f"{base_url}/register",
            json={
                "client_name": "Evil Client",
                "redirect_uris": ["http://evil.example.com/callback"],
            },
            timeout=5.0,
        )
        assert bad_reg.status_code == 400

        reg = httpx.post(
            f"{base_url}/register",
            json={
                "client_name": "Claude Web",
                "redirect_uris": [redirect_uri],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post",
            },
            timeout=5.0,
        )
        assert reg.status_code == 201, reg.text
        client_data = reg.json()
        client_id = client_data["client_id"]
        client_secret = client_data["client_secret"]

        # 4. Authorization + Consent UI (CSRF checked, invalid auth handled, human scopes capped)
        with httpx.Client(follow_redirects=False, timeout=5.0) as browser:
            auth_resp = browser.get(
                f"{base_url}/authorize",
                params={
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "state-web-123",
                    "scope": " ".join(pr_mcp.json()["scopes_supported"]),
                    "resource": f"{base_url}/mcp",
                },
            )
            assert auth_resp.status_code == 302
            consent_loc = auth_resp.headers["location"]
            assert "/oauth/consent?tx=" in consent_loc

            consent_get = browser.get(consent_loc)
            assert consent_get.status_code == 200
            assert "default-src 'self'" in consent_get.headers.get("content-security-policy", "")
            assert "Claude Web" in consent_get.text
            assert "claude.ai" in consent_get.text
            assert "agent:read" in consent_get.text and "agent:write" in consent_get.text

            tx_match = re.search(r'name="tx"\s+value="([^"]+)"', consent_get.text)
            csrf_match = re.search(r'name="csrf_token"\s+value="([^"]+)"', consent_get.text)
            assert tx_match and csrf_match
            tx_val = html.unescape(tx_match.group(1))
            csrf_val = html.unescape(csrf_match.group(1))

            # CSRF mismatch fails with 403
            csrf_bad = browser.post(
                f"{base_url}/oauth/consent",
                data={"tx": tx_val, "csrf_token": "tampered", "action": "approve", "token": "bad"},
            )
            assert csrf_bad.status_code == 403

            # Invalid token returns 401 and refreshes CSRF so legitimate user can retry
            bad_tok_resp = browser.post(
                f"{base_url}/oauth/consent",
                data={
                    "tx": tx_val,
                    "csrf_token": csrf_val,
                    "action": "approve",
                    "token": "not.a.jwt",
                },
            )
            assert bad_tok_resp.status_code == 401
            csrf2 = html.unescape(
                re.search(r'name="csrf_token"\s+value="([^"]+)"', bad_tok_resp.text).group(1)  # type: ignore[union-attr]
            )

            # Wrapped quotes/whitespace paste succeeds, and human:confirm/admin:* stay capped!
            admin_login_tok = issue_access_token(
                cfg,
                user_id="alex",
                agent_id="human-cli-alex",
                workspace_id="acme",
                scopes=["agent:read", "agent:write", "human:confirm", "admin:*"],
            )
            wrapped_login_tok = f' "{admin_login_tok[:20]}\n  {admin_login_tok[20:]}" '
            approve_resp = browser.post(
                f"{base_url}/oauth/consent",
                data={
                    "tx": tx_val,
                    "csrf_token": csrf2,
                    "action": "approve",
                    "token": wrapped_login_tok,
                    "agent_label": "",
                },
            )
            assert approve_resp.status_code == 302
            cb_loc = approve_resp.headers["location"]
            parsed_cb = urlparse(cb_loc)
            assert f"{parsed_cb.scheme}://{parsed_cb.netloc}{parsed_cb.path}" == redirect_uri
            cb_qs = parse_qs(parsed_cb.query)
            assert cb_qs["state"] == ["state-web-123"]
            auth_code = cb_qs["code"][0]

            # Approval cleared the CSRF cookie AND consumed tx cleanly
            replay_tx = browser.post(
                f"{base_url}/oauth/consent",
                data={
                    "tx": tx_val,
                    "csrf_token": csrf2,
                    "action": "approve",
                    "token": admin_login_tok,
                },
            )
            assert replay_tx.status_code == 403
            assert browser.get(consent_loc).status_code == 400

        # 5. Token exchange enforces PKCE & single-use code
        wrong_pkce = httpx.post(
            f"{base_url}/token",
            data={
                "grant_type": "authorization_code",
                "code": auth_code,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
                "client_secret": client_secret,
                "code_verifier": "wrong-verifier-0123456789012345678901234567890",
            },
            timeout=5.0,
        )
        assert wrong_pkce.status_code == 400
        assert wrong_pkce.json()["error"] == "invalid_grant"

        tok_resp = httpx.post(
            f"{base_url}/token",
            data={
                "grant_type": "authorization_code",
                "code": auth_code,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
                "client_secret": client_secret,
                "code_verifier": verifier,
            },
            timeout=5.0,
        )
        assert tok_resp.status_code == 200, tok_resp.text
        tok_data = tok_resp.json()
        access_tok = tok_data["access_token"]
        refresh_tok = tok_data["refresh_token"]
        assert set(tok_data["scope"].split()) == {"agent:read", "agent:write"}

        # Single-use authorization code replay fails
        replay_code = httpx.post(
            f"{base_url}/token",
            data={
                "grant_type": "authorization_code",
                "code": auth_code,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
                "client_secret": client_secret,
                "code_verifier": verifier,
            },
            timeout=5.0,
        )
        assert replay_code.status_code == 400
        assert replay_code.json()["error"] == "invalid_grant"

        # Privilege cap verification: OAuth token CANNOT confirm or mint admin tokens
        oauth_principal = verify_access_token(access_tok, cfg)
        assert oauth_principal.agent_id == "claude-web"
        assert "human:confirm" not in oauth_principal.scopes
        assert "admin:*" not in oauth_principal.scopes

        # 6. End-to-end Streamable HTTP MCP tool call with OAuth access token
        async def call_mcp_tools() -> tuple[str, str]:
            async with httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {access_tok}"}, timeout=15.0
            ) as http_client:
                async with streamable_http_client(f"{base_url}/mcp", http_client=http_client) as (
                    read,
                    write,
                ):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        pf_res = await session.call_tool("check_goals", {"query": "oauth"})
                        pf_data = json.loads(pf_res.content[0].text)  # type: ignore[union-attr]
                        pub_res = await session.call_tool(
                            "publish_context",
                            {
                                "preflight_token": pf_data["preflight_token"],
                                "artifact_type": "PROPOSAL",
                                "title": "Remote OAuth 2.1 Goal",
                                "context": "Published cleanly from web OAuth session.",
                                "domain_tags": ["oauth", "web"],
                            },
                        )
                        pub_data = json.loads(pub_res.content[0].text)  # type: ignore[union-attr]
                        return pub_data["goal"]["goal_id"], pub_data["artifact"]["artifact_id"]

        goal_id, art_id = asyncio.run(call_mcp_tools())
        assert goal_id.startswith("GOAL-")

        confirm_denied = httpx.post(
            f"{base_url}/api/v1/artifacts/{art_id}/confirm",
            headers={"Authorization": f"Bearer {access_tok}"},
            json={"target_state": "HUMAN_CONFIRMED"},
            timeout=5.0,
        )
        assert confirm_denied.status_code == 403

        # 7. Refresh token rotation & revocation
        escalated = httpx.post(
            f"{base_url}/token",
            data={
                "scope": "admin:*",
                "grant_type": "refresh_token",
                "refresh_token": refresh_tok,
                "client_id": client_id,
                "client_secret": client_secret,
            },
            timeout=5.0,
        )
        assert escalated.status_code == 400
        refreshed = httpx.post(
            f"{base_url}/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_tok,
                "client_id": client_id,
                "client_secret": client_secret,
            },
            timeout=5.0,
        )
        assert refreshed.status_code == 200
        tok2 = refreshed.json()["access_token"]
        refresh2 = refreshed.json()["refresh_token"]
        assert refresh2 != refresh_tok

        # Old refresh token fails after rotation
        old_refresh_reuse = httpx.post(
            f"{base_url}/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_tok,
                "client_id": client_id,
                "client_secret": client_secret,
            },
            timeout=5.0,
        )
        assert old_refresh_reuse.status_code == 400

        # Revoking access token immediately invalidates it on /mcp
        rev = httpx.post(
            f"{base_url}/revoke",
            data={
                "token": tok2,
                "token_type_hint": "access_token",
                "client_id": client_id,
                "client_secret": client_secret,
            },
            timeout=5.0,
        )
        assert rev.status_code == 200

        revoked_mcp = httpx.post(
            f"{base_url}/mcp",
            headers={"Authorization": f"Bearer {tok2}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            timeout=5.0,
        )
        assert revoked_mcp.status_code == 401

        revoked_rest = httpx.get(
            f"{base_url}/api/v1/goals",
            headers={"Authorization": f"Bearer {tok2}"},
            timeout=5.0,
        )
        assert revoked_rest.status_code == 401


def test_oauth_consent_deny_and_concurrent_code_exchange_race(tmp_path: Path) -> None:
    verifier, challenge = _pkce_pair()
    gemini_cb = "https://oauth-redirect.googleusercontent.com/r/agentconnect"

    with _live_oauth_hub(tmp_path) as (base_url, cfg):
        reg = httpx.post(
            f"{base_url}/register",
            json={
                "client_name": "Gemini Custom App",
                "redirect_uris": [gemini_cb],
                "token_endpoint_auth_method": "none",
            },
            timeout=5.0,
        )
        assert reg.status_code == 201
        client_id = reg.json()["client_id"]

        with httpx.Client(follow_redirects=False, timeout=5.0) as browser:
            # Deny path
            a1 = browser.get(
                f"{base_url}/authorize",
                params={
                    "client_id": client_id,
                    "redirect_uri": gemini_cb,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "deny-state",
                },
            )
            c1 = browser.get(a1.headers["location"])
            tx1 = html.unescape(re.search(r'name="tx"\s+value="([^"]+)"', c1.text).group(1))  # type: ignore[union-attr]
            csrf1 = html.unescape(
                re.search(r'name="csrf_token"\s+value="([^"]+)"', c1.text).group(1)  # type: ignore[union-attr]
            )
            deny_resp = browser.post(
                f"{base_url}/oauth/consent",
                data={"tx": tx1, "csrf_token": csrf1, "action": "deny"},
            )
            assert deny_resp.status_code == 302
            qs = parse_qs(urlparse(deny_resp.headers["location"]).query)
            assert qs["error"] == ["access_denied"]
            assert qs["state"] == ["deny-state"]

            # Approve + race /token 4-way: ONLY ONE exchange succeeds
            a2 = browser.get(
                f"{base_url}/authorize",
                params={
                    "client_id": client_id,
                    "redirect_uri": gemini_cb,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "race-state",
                    "scope": "agent:read",
                },
            )
            c2 = browser.get(a2.headers["location"])
            assert "agent:read" in c2.text and "agent:write" not in c2.text
            tx2 = html.unescape(re.search(r'name="tx"\s+value="([^"]+)"', c2.text).group(1))  # type: ignore[union-attr]
            csrf2 = html.unescape(
                re.search(r'name="csrf_token"\s+value="([^"]+)"', c2.text).group(1)  # type: ignore[union-attr]
            )
            login_tok = issue_access_token(cfg, user_id="jordan", workspace_id="acme")
            ok_resp = browser.post(
                f"{base_url}/oauth/consent",
                data={"tx": tx2, "csrf_token": csrf2, "action": "approve", "token": login_tok},
            )
            code = parse_qs(urlparse(ok_resp.headers["location"]).query)["code"][0]

        def _exchange(_: int) -> httpx.Response:
            return httpx.post(
                f"{base_url}/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": gemini_cb,
                    "client_id": client_id,
                    "code_verifier": verifier,
                },
                timeout=5.0,
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            responses = list(pool.map(_exchange, range(4)))
        statuses = [response.status_code for response in responses]
        assert statuses.count(200) == 1
        assert statuses.count(400) == 3
        granted = next(r.json() for r in responses if r.status_code == 200)
        assert granted["scope"] == "agent:read"
        assert verify_access_token(granted["access_token"], cfg).scopes == ["agent:read"]

        async def check_reader() -> None:
            headers = {"Authorization": f"Bearer {granted['access_token']}"}
            async with (
                httpx2.AsyncClient(headers=headers, timeout=15.0) as client,
                streamable_http_client(f"{base_url}/mcp", http_client=client) as (read, write),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                search = await session.call_tool("check_goals", {"query": "cache"})
                assert not search.is_error
                publish = await session.call_tool(
                    "publish_context",
                    {
                        "preflight_token": json.loads(search.content[0].text)["preflight_token"],
                        "artifact_type": "PROPOSAL",
                        "title": "Cache policy",
                        "context": "Read-only clients cannot publish.",
                    },
                )
                assert publish.is_error and "agent:write" in publish.content[0].text

        asyncio.run(check_reader())


@pytest.fixture
def uvicorn_options(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    options: dict[str, Any] = {}

    def run(app, **kwargs):
        options.clear()
        options.update(kwargs)
        with TestClient(app, base_url="http://127.0.0.1") as client:
            assert client.get("/readyz").status_code == 200

    monkeypatch.setattr(uvicorn, "run", run)
    return options


def test_cli_init_web_targets_and_tunnel_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, uvicorn_options
) -> None:
    runner = CliRunner()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTCONNECT_AUTH_MODE", "token")
    monkeypatch.setenv("AGENTCONNECT_SECRET_KEY", "cli-web-test-secret-key-at-least-32b!")
    monkeypatch.setenv("AGENTCONNECT_SQLITE_PATH", str(tmp_path / "cli.db"))

    for target in ("claude-web", "gemini-web"):
        out_file = tmp_path / f"{target}.json"
        res = runner.invoke(
            cli_app,
            [
                "init",
                "--user",
                "alex",
                "--client",
                target,
                "--url",
                "https://hub.example.com/mcp",
                "--out",
                str(out_file),
            ],
        )
        assert res.exit_code == 0, res.output
        payload = json.loads(out_file.read_text(encoding="utf-8"))
        assert payload["mcpServerUrl"] == "https://hub.example.com/mcp"
        assert payload["oauthProtectedResourceMetadata"] == (
            "https://hub.example.com/.well-known/oauth-protected-resource"
        )
        verified = verify_access_token(
            payload["oauthApprovalToken"],
            Settings(secret_key="cli-web-test-secret-key-at-least-32b!"),
        )
        assert "human:confirm" not in verified.scopes

    # Missing cloudflared gives clear install message and exit code 1
    monkeypatch.setattr(shutil, "which", lambda name: None)
    missing = runner.invoke(cli_app, ["tunnel"])
    assert missing.exit_code == 1
    assert "cloudflared" in missing.output

    # Successful tunnel command parses trycloudflare URL, configures public_url, and cleans up
    class _FakeProc:
        def __init__(self) -> None:
            self.terminated = False
            self.stdout = iter(["INF +--- https://demo-hub.trycloudflare.com ---+\n"])

        def poll(self) -> int | None:
            return 0 if self.terminated else None

        def terminate(self) -> None:
            self.terminated = True

        def wait(self, timeout: float = 5.0) -> int:
            return 0

        def kill(self) -> None:
            self.terminated = True

    fake_proc = _FakeProc()
    captured: dict[str, Any] = {}
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/cloudflared")

    def _fake_popen(cmd: list[str], *a: Any, **kw: Any) -> _FakeProc:
        captured["cmd"] = cmd
        return fake_proc

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)

    ok_tunnel = runner.invoke(cli_app, ["tunnel", "--user", "alex", "--port", "8799"])
    assert ok_tunnel.exit_code == 0, ok_tunnel.output
    assert "https://demo-hub.trycloudflare.com/mcp" in ok_tunnel.output
    assert "--protocol" in captured["cmd"] and "http2" in captured["cmd"]
    assert uvicorn_options["port"] == 8799
    assert uvicorn_options["proxy_headers"] is True
    assert uvicorn_options["forwarded_allow_ips"] == "127.0.0.1,::1"
    assert uvicorn_options["timeout_keep_alive"] == 65
    assert fake_proc.terminated is True

    serve = runner.invoke(cli_app, ["serve", "--forwarded-allow-ips", "10.20.0.0/24"])
    assert serve.exit_code == 0, serve.output
    assert uvicorn_options["forwarded_allow_ips"] == "10.20.0.0/24"


def test_sqlite_oauth_record_expiration_and_consumption(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "oauth.db")
    store.init_schema()
    now = utc_now()
    try:
        store.put_oauth_record(
            "oauth_code",
            "k1",
            {"client_id": "c1"},
            expires_at=now + timedelta(minutes=5),
        )
        listed = store.list_oauth_records("oauth_code", now=now)
        assert len(listed) == 1 and listed[0][0] == "k1" and listed[0][1] == {"client_id": "c1"}
        assert store.list_oauth_records("oauth_code", now=now + timedelta(minutes=10)) == []
        assert store.get_oauth_record("oauth_code", "k1", now=now) == {"client_id": "c1"}
        assert store.get_oauth_record("oauth_code", "k1", now=now + timedelta(minutes=10)) is None
        assert store.consume_oauth_record("oauth_code", "k1", now=now) == {"client_id": "c1"}
        assert store.consume_oauth_record("oauth_code", "k1", now=now) is None

        store.put_oauth_record(
            "oauth_code",
            "expired_key",
            {"client_id": "old"},
            expires_at=now - timedelta(minutes=1),
        )
        assert store.purge_retention(now) >= 1
    finally:
        store.close()


def test_favicon_no_content_and_consent_five_attempt_lockout(tmp_path: Path) -> None:
    with _live_oauth_hub(tmp_path) as (base_url, cfg):
        fav = httpx.get(f"{base_url}/favicon.ico", timeout=5.0)
        assert fav.status_code == 204
        assert "max-age=86400" in fav.headers.get("cache-control", "")

        assert cfg.mcp_session_idle_timeout_seconds == 60.0

        redirect_uri = "https://claude.ai/api/mcp/auth_callback"
        reg = httpx.post(
            f"{base_url}/register",
            json={
                "client_name": "Claude Web",
                "redirect_uris": [redirect_uri],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post",
            },
            timeout=5.0,
        )
        assert reg.status_code == 201
        client_id = reg.json()["client_id"]

        verifier = "b" * 64
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
            .rstrip(b"=")
            .decode("ascii")
        )
        with httpx.Client(follow_redirects=False, timeout=5.0) as browser:
            auth_resp = browser.get(
                f"{base_url}/authorize",
                params={
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "lock-state-1",
                    "scope": "agent:read agent:write",
                    "resource": f"{base_url}/mcp",
                },
            )
            assert auth_resp.status_code == 302
            consent_loc = auth_resp.headers["location"]
            consent_get = browser.get(consent_loc)
            assert consent_get.status_code == 200
            tx_val = html.unescape(
                re.search(r'name="tx"\s+value="([^"]+)"', consent_get.text).group(1)  # type: ignore[union-attr]
            )
            csrf_val = html.unescape(
                re.search(r'name="csrf_token"\s+value="([^"]+)"', consent_get.text).group(1)  # type: ignore[union-attr]
            )

            for attempt in range(1, 5):
                fail_resp = browser.post(
                    f"{base_url}/oauth/consent",
                    data={
                        "tx": tx_val,
                        "csrf_token": csrf_val,
                        "action": "approve",
                        "token": f"bad.jwt.{attempt}",
                    },
                )
                assert fail_resp.status_code == 401
                assert f"{5 - attempt} attempt(s) remaining" in fail_resp.text
                csrf_val = html.unescape(
                    re.search(r'name="csrf_token"\s+value="([^"]+)"', fail_resp.text).group(1)  # type: ignore[union-attr]
                )

            locked_resp = browser.post(
                f"{base_url}/oauth/consent",
                data={
                    "tx": tx_val,
                    "csrf_token": csrf_val,
                    "action": "approve",
                    "token": "bad.jwt.5",
                },
            )
            assert locked_resp.status_code == 429
            assert "Too many failed authentication attempts" in locked_resp.text
            # Transaction was consumed on lockout so re-opening consent link fails cleanly
            assert browser.get(consent_loc).status_code == 400


def test_cli_oauth_list_and_revoke(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "cli_oauth.db"
    monkeypatch.setenv("AGENTCONNECT_SECRET_KEY", "cli-oauth-secret-key-at-least-32-bytes!")
    monkeypatch.setenv("AGENTCONNECT_SQLITE_PATH", str(db_path))

    store = SQLiteStore(db_path)
    store.init_schema()
    now = utc_now()
    try:
        store.put_oauth_record(
            "oauth_client",
            "client_abc123",
            {
                "client_id": "client_abc123",
                "client_name": "Gemini Web",
                "redirect_uris": ["https://gemini.google.com/callback"],
                "token_endpoint_auth_method": "client_secret_post",
            },
        )
        store.put_oauth_record(
            "oauth_refresh",
            "sess_hash_987654",
            {
                "client_id": "client_abc123",
                "scopes": ["agent:read", "agent:write"],
                "principal": {"user_id": "alex", "agent_id": "gemini-web"},
            },
            expires_at=now + timedelta(days=7),
        )
        store.put_oauth_record(
            "oauth_code",
            "expired_code_1",
            {"client_id": "client_abc123"},
            expires_at=now - timedelta(minutes=5),
        )
    finally:
        store.close()

    runner = CliRunner()
    listed = runner.invoke(cli_app, ["oauth", "list", "--sqlite-path", str(db_path)])
    assert listed.exit_code == 0, listed.output
    assert "client_abc123" in listed.output
    assert "Gemini Web" in listed.output
    assert "gemini-web" in listed.output

    purged = runner.invoke(
        cli_app, ["oauth", "revoke", "--all-expired", "--sqlite-path", str(db_path)]
    )
    assert purged.exit_code == 0, purged.output
    assert "Purged" in purged.output

    prefix = runner.invoke(
        cli_app, ["oauth", "revoke", "client_abc", "--sqlite-path", str(db_path)]
    )
    assert prefix.exit_code == 1
    assert (
        runner.invoke(cli_app, ["token", "create", "--user", "alice", "--ttl-days", "91"]).exit_code
        == 2
    )
    revoked = runner.invoke(
        cli_app, ["oauth", "revoke", "client_abc123", "--sqlite-path", str(db_path)]
    )
    assert revoked.exit_code == 0, revoked.output
    assert "Revoked 1 client(s) and 1 refresh session(s)" in revoked.output

    missing = runner.invoke(
        cli_app, ["oauth", "revoke", "client_abc", "--sqlite-path", str(db_path)]
    )
    assert missing.exit_code == 1
    assert "No matching OAuth client or session" in missing.output


def test_sso_browser_flow_fail_closed_allowlist_and_single_use_callback(tmp_path: Path) -> None:
    # 1. Incomplete SSO settings fail fast
    with pytest.raises(ValueError, match="AGENTCONNECT_SSO_CLIENT_ID"):
        Settings(
            sqlite_path=tmp_path / "bad_sso.db",
            secret_key="sso-test-secret-key-at-least-32-bytes!!",
            sso_provider="github",
        )
    with pytest.raises(ValueError, match="https://"):
        Settings(
            sqlite_path=tmp_path / "bad_sso2.db",
            secret_key="sso-test-secret-key-at-least-32-bytes!!",
            sso_provider="oidc",
            sso_client_id="c1",
            sso_client_secret="s1",
            sso_issuer_url="http://sso.example.com",
        )

    # 2. Spin up hub with GitHub SSO enabled and strict user allowlist ("alex")
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    cfg = Settings(
        workspace_id="acme",
        sqlite_path=tmp_path / "sso_hub.db",
        auth_mode="token",
        secret_key="sso-e2e-secret-key-at-least-32-bytes!!",
        host="127.0.0.1",
        port=port,
        public_url=base_url,
        oauth_enabled=True,
        sso_provider="github",
        sso_client_id="gh-client-123",
        sso_client_secret="gh-secret-xyz",
        sso_allowed_users="alex",
        sso_allow_token_fallback=True,
        rate_limit_rpm=300,
    )
    app = create_http_app(cfg, stateless_http=True, start_background_worker=False)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                if httpx.get(f"{base_url}/healthz", timeout=1.0).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)

        redirect_uri = "https://claude.ai/api/mcp/auth_callback"
        reg = httpx.post(
            f"{base_url}/register",
            json={
                "client_name": "Claude Web",
                "redirect_uris": [redirect_uri],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post",
            },
            timeout=5.0,
        ).json()
        client_id = reg["client_id"]
        client_secret = reg["client_secret"]

        verifier = "c" * 64
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
            .rstrip(b"=")
            .decode("ascii")
        )

        with httpx.Client(follow_redirects=False, timeout=5.0) as browser:
            auth_resp = browser.get(
                f"{base_url}/authorize",
                params={
                    "client_id": client_id,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "sso-state-1",
                    "scope": "agent:read agent:write",
                    "resource": f"{base_url}/mcp",
                },
            )
            assert auth_resp.status_code == 302
            consent_loc = auth_resp.headers["location"]
            assert "/oauth/consent?tx=" in consent_loc
            consent_get = browser.get(consent_loc)
            assert consent_get.status_code == 200
            assert "Continue with GitHub" in consent_get.text
            assert "/oauth/sso/start" in consent_get.text

            tx_val = html.unescape(
                re.search(r'name="tx"\s+value="([^"]+)"', consent_get.text).group(1)  # type: ignore[union-attr]
            )
            csrf_val = html.unescape(
                re.search(r'name="csrf_token"\s+value="([^"]+)"', consent_get.text).group(1)  # type: ignore[union-attr]
            )

            # CSRF mismatch blocked on /oauth/sso/start
            bad_sso = browser.post(
                f"{base_url}/oauth/sso/start",
                data={"tx": tx_val, "csrf_token": "tampered", "agent_label": "claude-web"},
            )
            assert bad_sso.status_code == 403

            cookies = {}

            def _start_sso() -> str:
                r = browser.post(
                    f"{base_url}/oauth/sso/start",
                    data={"tx": tx_val, "csrf_token": csrf_val, "agent_label": "claude-web"},
                )
                assert r.status_code == 302
                loc = r.headers["location"]
                assert "github.com/login/oauth/authorize" in loc
                qs = parse_qs(urlparse(loc).query)
                assert qs["code_challenge_method"] == ["S256"]
                assert "HttpOnly" in r.headers["set-cookie"]
                cookies[qs["state"][0]] = r.headers["set-cookie"].split(";", 1)[0].encode()
                return qs["state"][0]

            # Attempt 1: unapproved GitHub user 'eve' fails closed with 403 + state consumed
            sso_state_1 = _start_sso()
            sso_state_2 = _start_sso()

            async def _run_callbacks() -> tuple[int, str, int, int, str]:
                def _mock_transport(req: httpx.Request) -> httpx.Response:
                    if req.url.path == "/login/oauth/access_token":
                        raw = req.content.decode("utf-8")
                        if "code=eve-code" in raw:
                            return httpx.Response(200, json={"access_token": "tok-eve"})
                        return httpx.Response(200, json={"access_token": "tok-alex"})
                    if req.url.path == "/user":
                        if req.headers.get("authorization") == "Bearer tok-eve":
                            return httpx.Response(200, json={"login": "eve", "email": None})
                        return httpx.Response(200, json={"login": "alex", "email": None})
                    if req.url.path == "/user/emails":
                        if req.headers.get("authorization") == "Bearer tok-eve":
                            return httpx.Response(
                                200,
                                json=[{"email": "eve@evil.com", "verified": True, "primary": True}],
                            )
                        return httpx.Response(
                            200,
                            json=[{"email": "alex@acme.dev", "verified": True, "primary": True}],
                        )
                    return httpx.Response(404)

                transport = httpx.MockTransport(_mock_transport)
                store = SQLiteStore(cfg.sqlite_path)
                try:
                    # Build minimal fake GET requests for callback
                    async with httpx.AsyncClient(base_url=base_url) as _dummy:
                        pass

                    from starlette.requests import Request as StarletteRequest

                    def _make_cb_req(cb_code: str, cb_state: str) -> StarletteRequest:
                        qs = f"code={cb_code}&state={cb_state}".encode("ascii")
                        return StarletteRequest(
                            {
                                "type": "http",
                                "method": "GET",
                                "path": "/oauth/sso/callback",
                                "query_string": qs,
                                "headers": [(b"cookie", cookies[cb_state])],
                            }
                        )

                    factory = lambda: httpx.AsyncClient(transport=transport)  # noqa: E731
                    no_cookie = _make_cb_req("alex-code", sso_state_2)
                    no_cookie.scope["headers"] = []
                    assert (
                        await handle_sso_callback(
                            no_cookie, cfg, store, http_client_factory=factory
                        )
                    ).status_code == 400
                    eve_resp = await handle_sso_callback(
                        _make_cb_req("eve-code", sso_state_1),
                        cfg,
                        store,
                        http_client_factory=factory,
                    )
                    replay_resp = await handle_sso_callback(
                        _make_cb_req("alex-code", sso_state_1),
                        cfg,
                        store,
                        http_client_factory=factory,
                    )
                    ok_resp = await handle_sso_callback(
                        _make_cb_req("alex-code", sso_state_2),
                        cfg,
                        store,
                        http_client_factory=factory,
                    )
                    return (
                        eve_resp.status_code,
                        bytes(eve_resp.body).decode("utf-8"),
                        replay_resp.status_code,
                        ok_resp.status_code,
                        str(ok_resp.headers.get("location") or ""),
                    )
                finally:
                    store.close()

            eve_status, eve_body, replay_status, ok_status, ok_loc = asyncio.run(_run_callbacks())
            assert eve_status == 403 and "not authorized" in eve_body
            assert replay_status == 400
            assert ok_status == 302
            assert ok_loc.startswith(redirect_uri)
            auth_code = parse_qs(urlparse(ok_loc).query)["code"][0]

            tok_resp = httpx.post(
                f"{base_url}/token",
                data={
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "code_verifier": verifier,
                    "resource": f"{base_url}/mcp",
                },
                timeout=5.0,
            )
            assert tok_resp.status_code == 200, tok_resp.text
            access_jwt = tok_resp.json()["access_token"]
            principal = verify_access_token(access_jwt, cfg)
            assert principal.user_id == "alex"
            assert principal.agent_id == "claude-web"
            assert principal.scopes == ["agent:read", "agent:write"]
            assert not principal.has_scope("human:confirm")
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def test_dashboard_api_search_acl_oauth_control_and_integrations_status(tmp_path: Path) -> None:
    with _live_oauth_hub(tmp_path) as (base_url, cfg):
        alex_tok = issue_access_token(
            cfg,
            user_id="alex",
            agent_id="human-dashboard",
            workspace_id="acme",
            scopes=["agent:read", "agent:write", "human:confirm"],
        )
        jordan_tok = issue_access_token(
            cfg,
            user_id="jordan",
            agent_id="human-dashboard",
            workspace_id="acme",
            scopes=["agent:read", "agent:write", "human:confirm"],
        )

        # Seed two distinct goals + register OAuth client & active session
        store = SQLiteStore(cfg.sqlite_path)
        now = utc_now()
        try:
            from agentconnect.core.service import AgentConnectService
            from agentconnect.models import (
                ArtifactType,
                CallerPrincipal,
                StructuredArtifactBody,
                VisibilityScope,
            )

            svc = AgentConnectService(store, cfg)
            alex_p = CallerPrincipal(user_id="alex", agent_id="claude-web", workspace_id="acme")
            g_redis = svc.publish_context(
                alex_p,
                preflight_token=svc.check_goals(alex_p).preflight_token,
                artifact_type=ArtifactType.PROPOSAL,
                title="Redis Cluster TTL Policy",
                domain_tags=["redis", "cache"],
                visibility=VisibilityScope.TEAM_PUBLIC,
                structured_body=StructuredArtifactBody(
                    context="Lower p99 latency", proposed_option="volatile-lfu"
                ),
            ).goal
            svc.publish_context(
                alex_p,
                preflight_token=svc.check_goals(alex_p).preflight_token,
                artifact_type=ArtifactType.PROPOSAL,
                title="Billing Invoice Schema",
                domain_tags=["billing"],
                visibility=VisibilityScope.TEAM_PUBLIC,
                structured_body=StructuredArtifactBody(
                    context="Add tax column", proposed_option="numeric(12,2)"
                ),
            )
            store.put_oauth_record(
                "oauth_client",
                "dcr_client_1",
                {
                    "client_id": "dcr_client_1",
                    "client_name": "Gemini Web",
                    "redirect_uris": ["https://gemini.google.com/callback"],
                    "token_endpoint_auth_method": "client_secret_post",
                },
            )
            store.put_oauth_record(
                "oauth_refresh",
                "refresh_hash_abcdef123456",
                {
                    "client_id": "dcr_client_1",
                    "scopes": ["agent:read", "agent:write"],
                    "principal": {"user_id": "alex", "agent_id": "gemini-web"},
                },
                expires_at=now + timedelta(days=7),
            )
        finally:
            store.close()

        alex_h = {"Authorization": f"Bearer {alex_tok}"}
        jordan_h = {"Authorization": f"Bearer {jordan_tok}"}

        # Both ?query= and ?q= strictly filter matching goals
        by_query = httpx.get(
            f"{base_url}/api/v1/goals", headers=alex_h, params={"query": "redis"}, timeout=5.0
        )
        by_q = httpx.get(
            f"{base_url}/api/v1/goals", headers=alex_h, params={"q": "redis"}, timeout=5.0
        )
        assert by_query.status_code == 200 and by_q.status_code == 200
        assert [g["goal_id"] for g in by_query.json()["goals"]] == [g_redis.goal_id]
        assert [g["goal_id"] for g in by_q.json()["goals"]] == [g_redis.goal_id]

        # ACL endpoint restricts visibility from TEAM_PUBLIC to PROJECT_ACL
        acl_resp = httpx.post(
            f"{base_url}/api/v1/goals/{g_redis.goal_id}/acl",
            headers=alex_h,
            json={
                "visibility": "PROJECT_ACL",
                "acl_principals": ["group:payments", "user:alex"],
                "expected_revision": 1,
            },
            timeout=5.0,
        )
        assert acl_resp.status_code == 200, acl_resp.text
        assert acl_resp.json()["visibility"] == "PROJECT_ACL"
        assert "group:payments" in acl_resp.json()["acl_principals"]
        diff_resp = httpx.get(
            f"{base_url}/api/v1/goals/{g_redis.goal_id}/diff", headers=alex_h, timeout=5.0
        ).json()
        assert diff_resp["goal_visibility"] == "PROJECT_ACL"
        assert "group:payments" in diff_resp["goal_acl_principals"]
        # Jordan is no longer allowed to inspect g_redis
        assert (
            httpx.get(
                f"{base_url}/api/v1/goals/{g_redis.goal_id}/diff", headers=jordan_h, timeout=5.0
            ).status_code
            == 403
        )

        # Integration status endpoint
        st_resp = httpx.get(f"{base_url}/api/v1/integrations/status", headers=alex_h, timeout=5.0)
        assert st_resp.status_code == 200
        assert st_resp.json()["storage_backend"] == "sqlite"
        assert "PENDING" in st_resp.json()["outbox"]

        # OAuth Control API: ownership + revocation
        cl_resp = httpx.get(f"{base_url}/api/v1/oauth/clients", headers=alex_h, timeout=5.0)
        assert cl_resp.status_code == 200
        clients_list = cl_resp.json()["clients"]
        assert clients_list[0]["active_sessions"] == 1
        assert (
            httpx.get(f"{base_url}/api/v1/oauth/clients", headers=jordan_h).json()["clients"] == []
        )
        assert "client_secret" not in clients_list[0]

        ss_resp = httpx.get(f"{base_url}/api/v1/oauth/sessions", headers=alex_h, timeout=5.0)
        assert ss_resp.status_code == 200
        sess_id = ss_resp.json()["sessions"][0]["session_id"]

        # Non-owner Jordan cannot see or revoke Alex's session or client
        assert (
            httpx.get(f"{base_url}/api/v1/oauth/sessions", headers=jordan_h, timeout=5.0).json()[
                "sessions"
            ]
            == []
        )
        assert (
            httpx.delete(
                f"{base_url}/api/v1/oauth/sessions/{sess_id}", headers=jordan_h, timeout=5.0
            ).status_code
            == 403
        )
        assert (
            httpx.delete(
                f"{base_url}/api/v1/oauth/clients/dcr_client_1", headers=jordan_h, timeout=5.0
            ).status_code
            == 403
        )

        # Owner Alex revokes session & client cleanly
        del_s = httpx.delete(
            f"{base_url}/api/v1/oauth/sessions/{sess_id}", headers=alex_h, timeout=5.0
        )
        assert del_s.status_code == 200 and del_s.json()["revoked_sessions"] == 1
        orphan = httpx.delete(
            f"{base_url}/api/v1/oauth/clients/dcr_client_1", headers=jordan_h, timeout=5.0
        )
        assert orphan.status_code == 403
        admin = issue_access_token(cfg, user_id="admin", scopes=["admin:*"])
        admin_h = {"Authorization": f"Bearer {admin}"}
        del_c = httpx.delete(
            f"{base_url}/api/v1/oauth/clients/dcr_client_1", headers=admin_h, timeout=5.0
        )
        assert del_c.status_code == 200 and del_c.json()["revoked_clients"] == 1
        assert (
            httpx.delete(
                f"{base_url}/api/v1/oauth/clients/dcr_client_1", headers=admin_h, timeout=5.0
            ).status_code
            == 404
        )


def test_cli_doctor_and_fixed_named_tunnel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, uvicorn_options
) -> None:
    db_path = tmp_path / "doctor.db"
    monkeypatch.setenv("AGENTCONNECT_SECRET_KEY", "doctor-secret-key-at-least-32-bytes!!")
    monkeypatch.setenv("AGENTCONNECT_SQLITE_PATH", str(db_path))

    runner = CliRunner()
    doc_json = runner.invoke(cli_app, ["doctor", "--json", "--sqlite-path", str(db_path)])
    assert doc_json.exit_code == 0, doc_json.output
    parsed = json.loads(doc_json.output)
    assert parsed["storage_ready"] is True
    assert parsed["persistent_secret_configured"] is True
    assert "doctor-secret-key" not in doc_json.output

    # Fixed named tunnel uses TUNNEL_TOKEN env var (never argv) + --public-url
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/cloudflared")
    captured: dict[str, Any] = {}

    class _FakeProc:
        def __init__(self) -> None:
            self.stdout = iter(["INF Registered tunnel connection\n"])
            self.terminated = False

        def poll(self) -> int | None:
            return None

        def terminate(self) -> None:
            self.terminated = True

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def kill(self) -> None:
            pass

    def _fake_popen(cmd: list[str], **kw: Any) -> _FakeProc:
        captured["cmd"] = cmd
        captured["env"] = kw.get("env", {})
        return _FakeProc()

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)

    fixed_res = runner.invoke(
        cli_app,
        [
            "tunnel",
            "--public-url",
            "https://hub.acme.example.com",
            "--tunnel-token",
            "cf-named-tok-secret",
            "--port",
            "8798",
            "--sqlite-path",
            str(db_path),
        ],
    )
    assert fixed_res.exit_code == 0, fixed_res.output
    assert uvicorn_options["port"] == 8798
    assert "https://hub.acme.example.com/mcp" in fixed_res.output
    assert captured["cmd"][-1] == "run"
    assert "cf-named-tok-secret" not in " ".join(captured["cmd"])
    assert captured["env"]["TUNNEL_TOKEN"] == "cf-named-tok-secret"


async def test_untrusted_private_peer_cannot_override_ip_or_sso_callback() -> None:
    cfg = Settings(
        secret_key="test-proxy-secret-at-least-32-bytes",
        rate_limit_rpm=1,
        sso_provider="github",
        sso_client_id="test-client",
        sso_client_secret="test-secret",
    )
    with closing(SQLiteStore(":memory:")) as store:
        app = create_http_app(cfg, store, start_background_worker=False)
        transport = httpx.ASGITransport(app=app, client=("10.0.0.2", 54321))
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
            for i, status in enumerate((200, 429)):
                headers = {"X-Forwarded-For": f"192.0.2.{i}", "CF-Connecting-IP": f"192.0.2.{i}"}
                session = await client.get("/api/v1/auth/session", headers=headers)
                assert session.status_code == status
            headers = {"X-Forwarded-Host": "example.org", "X-Forwarded-Proto": "https"}
            login = await client.get("/oauth/dashboard/login", headers=headers)
            query = parse_qs(urlparse(login.headers["location"]).query)
            assert query["redirect_uri"] == [
                f"{cfg.effective_public_base_url()}/oauth/sso/callback"
            ]


def test_trusted_proxy_rate_limit_metrics_guard_dashboard_sso_cookie_and_ingest_api(
    tmp_path: Path,
) -> None:
    import jwt as pyjwt
    from cryptography.hazmat.primitives.asymmetric import rsa

    from agentconnect.security.oauth_provider import DASHBOARD_COOKIE_NAME

    priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_jwk = json.loads(pyjwt.algorithms.RSAAlgorithm.to_jwk(priv_key.public_key()))
    pub_jwk["kid"] = "oidc-k1"
    pub_jwk["use"] = "sig"

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    cfg = Settings(
        workspace_id="acme",
        sqlite_path=tmp_path / "phase4_hub.db",
        auth_mode="token",
        secret_key="phase4-e2e-secret-key-at-least-32-bytes!",
        host="127.0.0.1",
        port=port,
        public_url=base_url,
        oauth_enabled=True,
        validate_token_resource=True,
        trust_proxy_headers=True,
        rate_limit_rpm=2,
        sso_provider="oidc",
        sso_client_id="oidc-client-1",
        sso_client_secret="oidc-secret-1",
        sso_issuer_url="https://idp.example.com",
        sso_authorize_url="https://idp.example.com/auth",
        sso_token_url="https://idp.example.com/token",
        sso_userinfo_url="https://idp.example.com/userinfo",
        sso_allowed_domains="acme.com",
    )
    app = create_http_app(cfg, stateless_http=True, start_background_worker=False)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                if httpx.get(f"{base_url}/healthz", timeout=1.0).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)

        assert httpx.get(f"{base_url}/metrics", timeout=5.0).status_code == 200
        forwarded = {"X-Forwarded-For": "198.51.100.5"}
        assert httpx.get(f"{base_url}/metrics", headers=forwarded, timeout=5.0).status_code == 401

        with httpx.Client(base_url=base_url, timeout=5.0) as proxy:
            for i, status in enumerate((200, 200, 429)):
                headers = {
                    "X-Forwarded-For": f"192.0.2.{i}, 203.0.113.10",
                    "CF-Connecting-IP": f"192.0.2.{i}",
                }
                assert proxy.get("/api/v1/auth/session", headers=headers).status_code == status
            assert proxy.get("/api/v1/auth/session", headers=forwarded).status_code == 200

        # 3. RFC 8707 rejects mismatched resource at /authorize
        reg = httpx.post(
            f"{base_url}/register",
            json={
                "client_name": "Claude Web",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post",
            },
            timeout=5.0,
        ).json()
        with httpx.Client(follow_redirects=False, timeout=5.0) as browser:
            bad_res_auth = browser.get(
                f"{base_url}/authorize",
                params={
                    "client_id": reg["client_id"],
                    "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                    "response_type": "code",
                    "code_challenge": "a" * 43,
                    "code_challenge_method": "S256",
                    "state": "st1",
                    "scope": "agent:read",
                    "resource": "https://other.example.com/mcp",
                },
            )
            assert bad_res_auth.status_code == 302
            assert "invalid_target" in bad_res_auth.headers["location"]

            # 4. Dashboard OIDC login with RSA-signed id_token + nonce -> HttpOnly cookie
            from agentconnect.security.oauth_provider import handle_dashboard_sso_login

            async def _dash_sso_flow() -> tuple[int, str]:
                def _idp_transport(req: httpx.Request) -> httpx.Response:
                    if str(req.url).endswith("/.well-known/openid-configuration"):
                        return httpx.Response(
                            200,
                            json={
                                "issuer": "https://idp.example.com",
                                "authorization_endpoint": "https://idp.example.com/auth",
                                "token_endpoint": "https://idp.example.com/token",
                                "userinfo_endpoint": "https://idp.example.com/userinfo",
                                "jwks_uri": "https://idp.example.com/jwks.json",
                            },
                        )
                    if str(req.url) == "https://idp.example.com/jwks.json":
                        return httpx.Response(200, json={"keys": [pub_jwk]})
                    if str(req.url) == "https://idp.example.com/token":
                        return httpx.Response(
                            200,
                            json={"access_token": "idp-at", "id_token": signed_id_token},
                        )
                    if str(req.url) == "https://idp.example.com/userinfo":
                        return httpx.Response(
                            200,
                            json={
                                "sub": "user-123",
                                "email": "alex@acme.com",
                                "email_verified": True,
                            },
                        )
                    return httpx.Response(404)

                from starlette.requests import Request as StarletteRequest

                store = SQLiteStore(cfg.sqlite_path)
                try:
                    factory = lambda: httpx.AsyncClient(  # noqa: E731
                        transport=httpx.MockTransport(_idp_transport)
                    )
                    start_req = StarletteRequest(
                        {
                            "type": "http",
                            "method": "GET",
                            "path": "/oauth/dashboard/login",
                            "query_string": b"",
                            "headers": [(b"host", f"127.0.0.1:{port}".encode("ascii"))],
                        }
                    )
                    login_resp = await handle_dashboard_sso_login(
                        start_req, cfg, store, http_client_factory=factory
                    )
                    assert login_resp.status_code == 302
                    idp_qs = parse_qs(urlparse(login_resp.headers["location"]).query)
                    signed_id_token = pyjwt.encode(
                        {
                            "iss": "https://idp.example.com",
                            "aud": "oidc-client-1",
                            "sub": "user-123",
                            "email": "alex@acme.com",
                            "email_verified": True,
                            "nonce": idp_qs["nonce"][0],
                            "exp": int(time.time()) + 300,
                        },
                        priv_key,
                        algorithm="RS256",
                        headers={"kid": "oidc-k1"},
                    )
                    cb_req = StarletteRequest(
                        {
                            "type": "http",
                            "method": "GET",
                            "path": "/oauth/sso/callback",
                            "query_string": f"code=c1&state={idp_qs['state'][0]}".encode("ascii"),
                            "headers": [
                                (
                                    b"cookie",
                                    login_resp.headers["set-cookie"].split(";", 1)[0].encode(),
                                )
                            ],
                        }
                    )
                    cb_resp = await handle_sso_callback(
                        cb_req, cfg, store, http_client_factory=factory
                    )
                    set_cookie = cb_resp.headers.get("set-cookie", "")
                    match = re.search(rf"{DASHBOARD_COOKIE_NAME}=([^;]+)", set_cookie)
                    assert match is not None
                    return cb_resp.status_code, match.group(1)
                finally:
                    store.close()

            cb_status, cookie_val = asyncio.run(_dash_sso_flow())
            assert cb_status == 302

            # Cookie session authenticates /api/v1/auth/session and /api/v1/transcripts/ingest
            browser.cookies.set(DASHBOARD_COOKIE_NAME, cookie_val, domain="127.0.0.1")
            sess_info = browser.get(
                f"{base_url}/api/v1/auth/session",
            )
            assert sess_info.status_code == 200 and sess_info.json()["authenticated"] is True

            # POST via cookie without X-AgentConnect-CSRF header is blocked (403)
            csrf_fail = browser.post(
                f"{base_url}/api/v1/transcripts/ingest",
                json={"transcript_text": "Alex: Keep p99 < 20ms."},
            )
            assert csrf_fail.status_code == 403

            # With CSRF header it stages cleanly (201) + CLI ingest-call works too
            staged_http = browser.post(
                f"{base_url}/api/v1/transcripts/ingest",
                headers={"X-AgentConnect-CSRF": "1"},
                json={
                    "transcript_text": "Alex: Must stay under 20ms p99.",
                    "title": "Latency Call",
                },
            )
            assert staged_http.status_code == 201
            assert staged_http.json()["decision"]["status"] == "PENDING_HUMAN"

            # Logout revokes JTI
            logout_resp = browser.post(
                f"{base_url}/api/v1/auth/logout",
                headers={"X-AgentConnect-CSRF": "1"},
            )
            assert logout_resp.status_code == 200
            browser.cookies.set(DASHBOARD_COOKIE_NAME, cookie_val, domain="127.0.0.1")
            after_logout = browser.get(
                f"{base_url}/api/v1/auth/session",
            )
            assert after_logout.json()["authenticated"] is False

        # 5. CLI ingest-call test
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


@pytest.mark.parametrize(
    ("profile", "claims", "expected"),
    [
        (
            {"preferred_username": "alex", "email": "alex@acme.com", "email_verified": False},
            {},
            403,
        ),
        ({"email": "alex@acme.com", "email_verified": "false"}, {}, 403),
        (
            {"preferred_username": "alex", "email": "verified@acme.com", "email_verified": True},
            {},
            "verified@acme.com",
        ),
        ({"sub": "accepted-sub", "preferred_username": "alex"}, {}, "accepted-sub"),
        ({"email": "alex@acme.com"}, {"sub": "different", "email_verified": True}, 502),
        ({"email": "alex@acme.com"}, {"sub": "id-1", "email_verified": True}, 403),
    ],
)
async def test_sso_uses_verified_identity(profile, claims, expected, monkeypatch):
    from starlette.requests import Request

    from agentconnect.security import oauth_provider as oauth

    cfg = Settings(
        sso_provider="oidc",
        sso_client_id="id",
        sso_client_secret="secret",
        sso_authorize_url="https://sso.example/authorize",
        sso_token_url="https://sso.example/token",
        sso_userinfo_url="https://sso.example/profile",
        sso_allowed_users="alex,alex@acme.com,accepted-sub",
        sso_allowed_domains="acme.com",
    )
    assert not cfg.sso_allow_token_fallback

    async def verify_id(*args, **kwargs):
        return claims

    monkeypatch.setattr(oauth, "_verify_oidc_id_token", verify_id)

    def mock(req):
        if req.url.path == "/token":
            return httpx.Response(
                200, json={"access_token": "ok", "id_token": "test" if claims else ""}
            )
        return httpx.Response(200, json={"sub": "id-1", **profile})

    def factory():
        return httpx.AsyncClient(transport=httpx.MockTransport(mock))

    with closing(SQLiteStore(":memory:")) as store:
        store.init_schema()
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/oauth/dashboard/login",
            "query_string": b"",
            "headers": [],
            "scheme": "http",
        }
        login = await oauth.handle_dashboard_sso_login(
            Request(scope), cfg, store, http_client_factory=factory
        )
        state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
        cookie = login.headers["set-cookie"].split(";", 1)[0].encode()
        callback = Request(
            dict(
                scope,
                path="/oauth/sso/callback",
                query_string=f"code=c&state={state}".encode(),
                headers=[(b"cookie", cookie)],
            )
        )
        result = await oauth.handle_sso_callback(callback, cfg, store, http_client_factory=factory)
        if isinstance(expected, int):
            assert result.status_code == expected
        else:
            assert result.status_code == 302
            token = result.headers["set-cookie"].split(";", 1)[0].split("=", 1)[1]
            assert verify_access_token(token, cfg).user_id == expected


def test_dashboard_lists_closed_goals_before_limiting_results(tmp_path: Path) -> None:
    with _live_oauth_hub(tmp_path) as (url, cfg):
        token = issue_access_token(
            cfg, user_id="alex", scopes=["agent:read", "agent:write", "human:confirm"]
        )
        with httpx.Client(base_url=url, headers={"Authorization": f"Bearer {token}"}) as client:

            def stage(title):
                response = client.post(
                    "/api/v1/transcripts/ingest",
                    json={"title": title, "transcript_text": "Alex: Keep latency under 20 ms."},
                )
                assert response.status_code == 201, response.text
                return response.json()

            first = stage("Archived migration")
            goal_id = first["goal"]["goal_id"]
            draft_id = first["decision"]["decision_id"]
            assert (
                client.post(
                    f"/api/v1/decisions/{draft_id}/confirm",
                    json={"approve": True, "new_goal_status": "CLOSED"},
                ).status_code
                == 200
            )
            ongoing = stage("Ongoing migration")
            pending_id = ongoing["goal"]["goal_id"]
            details = client.get("/api/v1/traces", params={"goal": goal_id}).json()
            assert details["trace"]["latest_decisions"][0]["decision_id"] == draft_id
            assert "preflight_token" not in details
            assert client.post(
                f"/api/v1/goals/{pending_id}/acl", json={"visibility": "PRIVATE_ONLY"}
            ).is_success
            other = issue_access_token(cfg, user_id="other", scopes=["agent:read"])
            filtered = client.get(
                "/api/v1/traces", headers={"Authorization": f"Bearer {other}"}
            ).json()
            assert [r["goal_id"] for r in filtered["goals"]] == [goal_id]
            assert filtered["trace"]["goal_id"] == goal_id
            assert pending_id not in json.dumps(filtered)
            assert (
                client.get(
                    "/api/v1/traces",
                    params={"goal": pending_id},
                    headers={"Authorization": f"Bearer {other}"},
                ).status_code
                == 403
            )

            def search(**params):
                response = client.get("/api/v1/goals", params=params)
                assert response.status_code == 200
                return [goal["goal_id"] for goal in response.json()["goals"]]

            assert goal_id in search()
            assert search(q="Archived") == [goal_id]
            assert search(status="CLOSED", limit=1) == [goal_id]
            assert goal_id not in search(status="ACTIVE")
            assert client.get("/api/v1/goals?status=UNKNOWN").status_code == 400
            reopened = client.post(
                f"/api/v1/goals/{goal_id}/reopen", json={"reason": "New findings"}
            )
            assert reopened.status_code == 200
            assert search(status="CLOSED") == []
            assert goal_id in search(status="ACTIVE")


@pytest.mark.asyncio
async def test_quickstart_is_an_isolated_trace(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / ".env").write_text("AGENTCONNECT_SECRET_KEY=invalid\n", encoding="utf8")
    monkeypatch.setenv("AGENTCONNECT_SQLITE_PATH", str(tmp_path / "team.db"))
    monkeypatch.setenv("AGENTCONNECT_ALLOWED_HOSTS", "hub.example.com")
    script = Path(__file__).resolve().parents[1] / "examples" / "quickstart.py"
    demo = await asyncio.create_subprocess_exec(
        sys.executable, str(script), cwd=tmp_path, stdout=asyncio.subprocess.PIPE
    )
    try:
        assert demo.stdout is not None
        await asyncio.wait_for(demo.stdout.readuntil(b"Dashboard: "), timeout=20)
        url = (await demo.stdout.readline()).decode().strip()
        assert urlparse(url).hostname == "127.0.0.1"
        goal_id = parse_qs(urlparse(url).query)["goal"][0]
        async with httpx.AsyncClient(base_url=url.split("?")[0], trust_env=False) as hub:
            response = await hub.get("/api/v1/traces")
            trace = response.raise_for_status().json()["trace"]
            assert trace["goal_id"] == goal_id
            assert len(trace["proposals"]) == 2
            assert "stock count" in trace["proposals"][1]["context"]
            assert trace["potential_conflicts"]
            assert not trace["pending_decisions"]
            decision = trace["latest_decisions"][0]
            assert decision["proposed_by_agent"] == "inventory"
            assert decision["decided_by"] == "sam"
    finally:
        if demo.returncode is None:
            demo.terminate()
        await demo.wait()
    assert not (tmp_path / "team.db").exists()
    assert not (tmp_path / ".agentconnect").exists()


def test_dashboard_read_only_trace(tmp_path: Path) -> None:
    playwright = pytest.importorskip("playwright.sync_api")
    expect = playwright.expect
    with _live_oauth_hub(tmp_path) as (url, cfg), playwright.sync_playwright() as pw:
        token = issue_access_token(
            cfg,
            user_id="alex" * 12 + "@example.com",
            scopes=["agent:read", "agent:write", "human:confirm"],
        )
        title = "Migration" + "Z" * 160
        with pw.chromium.launch() as browser:
            context = browser.new_context()
            page = context.new_page()
            staged = page.request.post(
                url + "/api/v1/transcripts/ingest",
                headers={"Authorization": f"Bearer {token}"},
                data={"title": title, "transcript_text": "Alex: Keep latency under 20 ms."},
            )
            assert staged.status == 201
            requests = []
            context.on("request", lambda req: requests.append((req.method, urlparse(req.url).path)))
            page.goto(url)
            expect(page.locator("#app")).to_be_hidden()
            expect(page.locator("#loading")).to_be_hidden()
            page.locator("#tokenInput").fill(token)
            page.locator("#connectBtn").click()
            expect(page.locator("#inlineAuthGroup")).to_be_hidden()
            expect(page.locator("#loading")).to_be_hidden()
            expect(page.locator(".trace-title")).to_have_text(title)
            expect(page.locator(".contribution")).to_have_count(1)
            expect(page.locator(".decision")).to_contain_text("Proposed")
            expect(page.locator("#trace :is(button,textarea,input,select,form)")).to_have_count(0)
            page.locator("#goalSearchInput").focus()
            page.keyboard.press("Tab")
            goal = page.locator(".goal-item")
            expect(goal).to_be_focused()
            assert goal.evaluate("el => getComputedStyle(el).outlineStyle !== 'none'")
            page.keyboard.press("Enter")
            for width in (1440, 768, 390, 320):
                page.set_viewport_size({"width": width, "height": 844})
                for selector in ("#trace", "html"):
                    assert page.locator(selector).evaluate("el => el.scrollWidth <= el.clientWidth")
            expect(page.locator(".sidebar")).to_be_hidden()
            page.locator("#menuBtn").click()
            expect(goal).to_be_visible()
            page.keyboard.press("Escape")
            expect(page.locator(".sidebar")).to_be_hidden()

            goal_id = staged.json()["goal"]["goal_id"]
            viewer = context.new_page()
            viewer.goto(f"{url}/?goal={goal_id}")
            viewer.locator("#tokenInput").fill(
                issue_access_token(cfg, user_id="bob", scopes=["agent:read"])
            )
            viewer.locator("#connectBtn").click()
            expect(viewer.locator(".decision")).to_contain_text("Proposed")
            decision_id = staged.json()["decision"]["decision_id"]
            confirmed = httpx.post(
                url + f"/api/v1/decisions/{decision_id}/confirm",
                headers={"Authorization": f"Bearer {token}"},
                json={"approve": True},
            )
            assert confirmed.status_code == 200
            expect(page.locator(".decision")).to_contain_text("Confirmed", timeout=12000)
            expect(viewer.locator(".decision")).to_contain_text("Confirmed", timeout=12000)
            restricted = httpx.post(
                url + f"/api/v1/goals/{goal_id}/acl",
                headers={"Authorization": f"Bearer {token}"},
                json={"visibility": "PRIVATE_ONLY"},
            )
            assert restricted.status_code == 200
            expect(viewer.locator("#trace")).to_contain_text("unavailable", timeout=12000)
            expect(viewer.locator("body")).not_to_contain_text(title)
            expect(page.locator(".trace-title")).to_have_text(title)
            assert all(method == "GET" for method, _ in requests)
            assert {path for _, path in requests if path.startswith("/api/")} == {
                "/api/v1/auth/session",
                "/api/v1/traces",
            }
            page.locator("#logoutBtn").click()
            expect(page.locator("#tokenInput")).to_be_visible()
            expect(page.locator(".trace-title")).to_have_count(0)
            expect(page.locator(".goal-item")).to_have_count(0)
