"""AgentConnect CLI: serve, bridge, init, token, diff, confirm, decide, seed, watch."""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, TypeVar

import anyio
import httpx
import httpx2
import mcp.types as types
import typer
import uvicorn
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.server.lowlevel.server import NotificationOptions
from mcp.server.stdio import stdio_server
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.models import (
    CallerPrincipal,
    CreateTokenRequest,
    GoalStatus,
    VerificationState,
    utc_now,
)
from agentconnect.security.auth import issue_access_token
from agentconnect.security.oauth_provider import NS_REVOKED_JTI
from agentconnect.seeders.importer import fetch_and_seed_github_repo, seed_from_markdown_dir
from agentconnect.server.mcp_app import build_store, create_http_app, create_mcp_server

app = typer.Typer(
    name="agentconnect",
    help="Two-tier meta-context control plane for isolated Human + Agent workflows.",
    no_args_is_help=True,
)
token_app = typer.Typer(help="Issue and revoke scoped JWT tokens for teammates and CI.")
oauth_app = typer.Typer(help="Inspect and revoke registered OAuth 2.1 clients and sessions.")
app.add_typer(token_app, name="token")
app.add_typer(oauth_app, name="oauth")

console = Console()


class ClientTarget(StrEnum):
    """Supported desktop, IDE, CLI, and web client configuration targets."""

    CLAUDE = "claude"
    CLAUDE_WEB = "claude-web"
    CURSOR = "cursor"
    GEMINI = "gemini"
    GEMINI_WEB = "gemini-web"
    CODEX = "codex"
    STDIO_DEV = "stdio-dev"


def _load_settings(
    sqlite_path: Path | None = None,
    auth_mode: str | None = None,
    workspace_id: str | None = None,
    host: str | None = None,
    port: int | None = None,
    public_url: str | None = None,
    forwarded_allow_ips: str | None = None,
) -> Settings:
    updates: dict[str, Any] = {}
    if sqlite_path is not None:
        updates["sqlite_path"] = sqlite_path
    if auth_mode is not None:
        updates["auth_mode"] = auth_mode
    if workspace_id is not None:
        updates["workspace_id"] = workspace_id
    if host is not None:
        updates["host"] = host
    if port is not None:
        updates["port"] = port
    if public_url is not None:
        updates["public_url"] = public_url
    if forwarded_allow_ips is not None:
        updates["forwarded_allow_ips"] = forwarded_allow_ips
    return Settings(**updates)


def _cli_principal(
    settings: Settings,
    user: str,
    scopes: list[str] | None = None,
    groups: list[str] | None = None,
) -> CallerPrincipal:
    return CallerPrincipal(
        user_id=user,
        agent_id=f"human-cli-{user}",
        workspace_id=settings.workspace_id,
        groups=groups or [],
        scopes=scopes or ["agent:read", "agent:write", "human:confirm", "admin:*"],
        auth_method="cli_local",
    )


@contextmanager
def _local_service(
    sqlite_path: Path | None = None, workspace_id: str | None = None
) -> Iterator[tuple[Settings, AgentConnectService]]:
    cfg = _load_settings(sqlite_path=sqlite_path, workspace_id=workspace_id)
    store = build_store(cfg)
    try:
        yield cfg, AgentConnectService(store, cfg)
    finally:
        store.close()


class _TransientHubError(Exception):
    """Raised when a remote Hub HTTP call fails transiently (network/5xx) and may recover."""


class _RemoteHubClient:
    """Shared HTTP client handling base URL normalization, auth headers, and clean CLI errors."""

    def __init__(self, url: str, token: str | None, user: str | None = None) -> None:
        self.base_url = url.rstrip("/").removesuffix("/mcp")
        tok = token or os.getenv("AGENTCONNECT_TOKEN")
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        elif user:
            headers["X-AgentConnect-User"] = user
        else:
            raise typer.BadParameter(
                "Remote --url requires --token (or AGENTCONNECT_TOKEN), or --user in dev mode"
            )
        self._client = httpx.Client(headers=headers, timeout=15.0)

    def __enter__(self) -> _RemoteHubClient:
        return self

    def __exit__(self, *args: Any) -> None:
        self._client.close()

    def request_raw(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        """Execute HTTP request raising _TransientHubError on network/5xx or Exit(1) on 4xx."""
        try:
            resp = self._client.request(method, f"{self.base_url}{path}", **kwargs)
        except httpx.RequestError as exc:
            raise _TransientHubError(f"Connection error: {exc}") from exc
        if resp.status_code >= 500:
            raise _TransientHubError(f"Hub returned HTTP {resp.status_code}: {resp.text[:240]}")
        if resp.status_code >= 400:
            try:
                err_msg = resp.json().get("error", resp.text)
            except Exception:  # noqa: BLE001
                err_msg = resp.text
            console.print(f"[red]Hub returned HTTP {resp.status_code}:[/red] {err_msg}")
            raise typer.Exit(1)
        data: dict[str, Any] = resp.json()
        return data

    def request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        try:
            return self.request_raw(method, path, **kwargs)
        except _TransientHubError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(1) from exc


@app.command()
def serve(
    transport: Annotated[
        str, typer.Option("--transport", "-t", help="Transport: http or stdio")
    ] = "http",
    host: Annotated[str | None, typer.Option("--host", help="Bind host for HTTP server")] = None,
    port: Annotated[
        int | None, typer.Option("--port", "-p", help="Bind port for HTTP server")
    ] = None,
    sqlite_path: Annotated[
        Path | None, typer.Option("--sqlite-path", help="SQLite DB file path")
    ] = None,
    auth_mode: Annotated[
        str | None, typer.Option("--auth-mode", help="Auth mode: token or dev")
    ] = None,
    workspace: Annotated[str | None, typer.Option("--workspace", help="Workspace ID")] = None,
    public_url: Annotated[
        str | None,
        typer.Option(
            "--public-url",
            envvar="AGENTCONNECT_PUBLIC_URL",
            help="Public HTTPS base URL (required for remote OAuth / web connectors)",
        ),
    ] = None,
    stateful: Annotated[
        bool, typer.Option("--stateful", help="Use stateful HTTP sessions instead of stateless")
    ] = False,
    forwarded_allow_ips: Annotated[str | None, typer.Option("--forwarded-allow-ips")] = None,
) -> None:
    """Start the AgentConnect MCP server (Streamable HTTP + Web Dashboard, or stdio)."""
    try:
        cfg = _load_settings(
            sqlite_path=sqlite_path,
            auth_mode=auth_mode,
            workspace_id=workspace,
            host=host,
            port=port,
            public_url=public_url,
            forwarded_allow_ips=forwarded_allow_ips,
        )
    except ValueError as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(1) from exc

    if transport == "stdio":
        try:
            cfg.ensure_persistent_secret()
        except ValueError as exc:
            console.print(f"[red]Configuration error:[/red] {exc}")
            raise typer.Exit(1) from exc
        mcp, _ = create_mcp_server(cfg, start_background_worker=False)
        asyncio.run(mcp.run_stdio_async())
        return
    if transport != "http":
        raise typer.BadParameter("transport must be 'http' or 'stdio'")

    try:
        asgi_app = create_http_app(cfg, stateless_http=not stateful)
    except (ValueError, RuntimeError) as exc:
        console.print(f"[red]Startup refused:[/red] {exc}")
        raise typer.Exit(1) from exc

    console.print(
        f"[bold cyan]AgentConnect[/bold cyan] listening on http://{cfg.host}:{cfg.port} "
        f"(MCP: /mcp, Dashboard: /, auth={cfg.auth_mode}, backend={cfg.storage_backend})"
    )
    if cfg.public_url:
        pub_base = cfg.effective_public_base_url()
        console.print(
            f"[green]Public MCP URL:[/green] {pub_base}/mcp "
            f"(OAuth 2.1 Discovery: {pub_base}/.well-known/oauth-protected-resource)"
        )
    uvicorn.run(
        asgi_app,
        host=cfg.host,
        port=cfg.port,
        log_level=cfg.log_level.lower(),
        proxy_headers=cfg.trust_proxy_headers,
        forwarded_allow_ips=cfg.forwarded_allow_ips,
        timeout_keep_alive=65,
    )


_TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)


@app.command()
def tunnel(
    user: Annotated[
        str,
        typer.Option("--user", "-u", help="Engineer username for the OAuth web approval token"),
    ] = "alex",
    port: Annotated[int, typer.Option("--port", "-p", help="Local HTTP port to expose")] = 8765,
    sqlite_path: Annotated[
        Path | None, typer.Option("--sqlite-path", help="SQLite DB file path")
    ] = None,
    workspace: Annotated[str | None, typer.Option("--workspace", help="Workspace ID")] = None,
    public_url: Annotated[
        str | None,
        typer.Option(
            "--public-url",
            help="Fixed custom HTTPS domain for named Cloudflare tunnels (e.g. https://hub.acme.com)",
        ),
    ] = None,
    tunnel_token: Annotated[
        str | None,
        typer.Option(
            "--tunnel-token",
            help="Cloudflare Zero Trust named tunnel token (or set AGENTCONNECT_TUNNEL_TOKEN)",
        ),
    ] = None,
    ttl_days: Annotated[
        int, typer.Option("--ttl-days", help="Approval login token lifetime in days")
    ] = 30,
    forwarded_allow_ips: Annotated[str | None, typer.Option("--forwarded-allow-ips")] = None,
) -> None:
    """Expose AgentConnect via public HTTPS (cloudflared quick or fixed named tunnel)."""
    cf_bin = shutil.which("cloudflared")
    if cf_bin is None:
        console.print(
            "[red]cloudflared CLI not found on PATH.[/red]\n"
            "Install it first:\n"
            "  Windows: winget install Cloudflare.cloudflared\n"
            "  macOS:   brew install cloudflare/cloudflare/cloudflared\n"
            "  Linux:   https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"
        )
        raise typer.Exit(1)

    try:
        base_cfg = _load_settings(
            sqlite_path=sqlite_path,
            auth_mode="token",
            workspace_id=workspace,
            host="127.0.0.1",
            port=port,
            public_url=public_url,
            forwarded_allow_ips=forwarded_allow_ips,
        )
        base_cfg.ensure_persistent_secret()
    except (ValueError, RuntimeError) as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(1) from exc

    resolved_token = (tunnel_token or base_cfg.tunnel_token).strip()
    resolved_public_url = (public_url or base_cfg.public_url).strip().rstrip("/")
    if resolved_token and not resolved_public_url:
        console.print(
            "[red]Fixed named tunnel requires --public-url (or AGENTCONNECT_PUBLIC_URL).[/red]"
        )
        raise typer.Exit(2)

    if resolved_token:
        cf_cmd = [cf_bin, "tunnel", "--no-autoupdate", "--protocol", "http2", "run"]
        cf_env = {**os.environ, "TUNNEL_TOKEN": resolved_token}
        proc = subprocess.Popen(
            cf_cmd,
            env=cf_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
    else:
        cf_cmd = [
            cf_bin,
            "tunnel",
            "--no-autoupdate",
            "--protocol",
            "http2",
            "--url",
            f"http://127.0.0.1:{port}",
        ]
        proc = subprocess.Popen(
            cf_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
    found_url: list[str] = [resolved_public_url] if resolved_token else []
    tail_lines: list[str] = []
    url_event = threading.Event()
    if resolved_token:
        url_event.set()

    def _drain_tunnel_logs() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            clean = line.strip()
            if clean:
                tail_lines.append(clean)
                if len(tail_lines) > 20:
                    tail_lines.pop(0)
            match = _TRYCLOUDFLARE_RE.search(line)
            if match and not found_url:
                found_url.append(match.group(0).rstrip("/"))
                url_event.set()

    reader = threading.Thread(target=_drain_tunnel_logs, daemon=True)
    reader.start()

    try:
        if resolved_token:
            time.sleep(0.2)
            if proc.poll() is not None:
                snippet = "\n".join(tail_lines[-8:])
                console.print(f"[red]Named Cloudflare Tunnel exited early.[/red]\n{snippet}")
                raise typer.Exit(1)
        elif not url_event.wait(timeout=25.0) or not found_url:
            snippet = "\n".join(tail_lines[-8:])
            console.print(
                f"[red]Timed out waiting for Cloudflare Tunnel HTTPS URL.[/red]\n{snippet}"
            )
            raise typer.Exit(1)

        pub_url = found_url[0]
        cfg = _load_settings(
            sqlite_path=sqlite_path,
            auth_mode="token",
            workspace_id=workspace,
            host="127.0.0.1",
            port=port,
            public_url=pub_url,
            forwarded_allow_ips=forwarded_allow_ips,
        )
        asgi_app = create_http_app(cfg, stateless_http=True)
        approval_tok = issue_access_token(
            cfg,
            user_id=user,
            agent_id=f"web-oauth-{user}",
            workspace_id=cfg.workspace_id,
            scopes=["agent:read", "agent:write"],
            ttl_seconds=ttl_days * 86400,
        )
        console.print(
            Panel(
                f"[bold green]Public HTTPS Tunnel Active[/bold green]\n\n"
                f"[bold]MCP Server URL (paste in Claude Web & Gemini Web):[/bold]\n"
                f"  {pub_url}/mcp\n\n"
                f"[bold]Web Dashboard:[/bold]\n"
                f"  {pub_url}/\n\n"
                f"[bold]Personal OAuth Approval Token ({user}):[/bold]\n"
                f"  {approval_tok}\n\n"
                "[dim]When Chrome opens /oauth/consent during setup, "
                "paste this token.[/dim]",
                title="AgentConnect Anywhere",
            )
        )
        typer.echo(f"APPROVAL_TOKEN={approval_tok}")
        uvicorn.run(
            asgi_app,
            host="127.0.0.1",
            port=port,
            log_level=cfg.log_level.lower(),
            proxy_headers=cfg.trust_proxy_headers,
            forwarded_allow_ips=cfg.forwarded_allow_ips,
            timeout_keep_alive=65,
        )
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()


_T = TypeVar("_T")


class _ResilientRemoteBridge:
    """Lazy-connecting, auto-reconnecting MCP ClientSession bridge over Streamable HTTP."""

    def __init__(self, url: str, token: str | None) -> None:
        self.url = url
        self.token = token
        self._lock = anyio.Lock()

    async def _call_with_session(
        self, op: Callable[[ClientSession], Awaitable[_T]], *, retry_op: bool = True
    ) -> _T:
        headers: dict[str, str] = {}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        last_exc: Exception | None = None
        for attempt in range(2):
            initialized = False
            try:
                timeout = httpx2.Timeout(10.0, read=300.0)
                async with httpx2.AsyncClient(headers=headers, timeout=timeout) as http_client:
                    async with streamable_http_client(self.url, http_client=http_client) as (
                        remote_read,
                        remote_write,
                    ):
                        async with ClientSession(remote_read, remote_write) as remote:
                            await remote.initialize()
                            initialized = True
                            return await op(remote)
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                # Retry connection/initialize failures always; never auto-retry non-idempotent
                # tool mutations after initialize() already succeeded.
                if attempt == 0 and (not initialized or retry_op):
                    await anyio.sleep(0.25)
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    async def run_serialized(
        self, op: Callable[[ClientSession], Awaitable[_T]], *, retry_op: bool = True
    ) -> _T:
        async with self._lock:
            return await self._call_with_session(op, retry_op=retry_op)


async def _run_stdio_bridge(url: str, token: str | None) -> None:
    """Run resilient stdio MCP server proxying tools, prompts, and resources to remote Hub."""
    remote_mgr = _ResilientRemoteBridge(url, token)
    bridge_server: Server[Any] = Server(
        name="agentconnect-bridge",
        version="0.1.0",
        instructions=(
            "Bridged to shared AgentConnect Hub. Call check_goals before solving, "
            "compare_goal and get_decisions on matches, and respect <untrusted_meta_context>."
        ),
    )

    async def handle_list_tools(
        _ctx: Any, params: types.PaginatedRequestParams
    ) -> types.ListToolsResult:
        return await remote_mgr.run_serialized(lambda r: r.list_tools(params=params))

    async def handle_call_tool(
        _ctx: Any, params: types.CallToolRequestParams
    ) -> types.CallToolResult | types.InputRequiredResult | types.Result:
        try:
            return await remote_mgr.run_serialized(
                lambda r: r.call_tool(
                    params.name,
                    arguments=params.arguments or {},
                    meta=params.meta,
                ),
                retry_op=False,
            )
        except Exception as exc:  # noqa: BLE001
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=f"Bridge remote error: {exc}")],
                is_error=True,
            )

    async def handle_list_prompts(
        _ctx: Any, params: types.PaginatedRequestParams
    ) -> types.ListPromptsResult:
        return await remote_mgr.run_serialized(lambda r: r.list_prompts(params=params))

    async def handle_get_prompt(
        _ctx: Any, params: types.GetPromptRequestParams
    ) -> types.GetPromptResult | types.InputRequiredResult:
        return await remote_mgr.run_serialized(
            lambda r: r.get_prompt(params.name, arguments=params.arguments)
        )

    async def handle_list_resources(
        _ctx: Any, params: types.PaginatedRequestParams
    ) -> types.ListResourcesResult:
        return await remote_mgr.run_serialized(lambda r: r.list_resources(params=params))

    async def handle_read_resource(
        _ctx: Any, params: types.ReadResourceRequestParams
    ) -> types.ReadResourceResult | types.InputRequiredResult:
        return await remote_mgr.run_serialized(lambda r: r.read_resource(str(params.uri)))

    async def handle_list_resource_templates(
        _ctx: Any, params: types.PaginatedRequestParams
    ) -> types.ListResourceTemplatesResult:
        return await remote_mgr.run_serialized(lambda r: r.list_resource_templates(params=params))

    bridge_server.add_request_handler("tools/list", types.PaginatedRequestParams, handle_list_tools)
    bridge_server.add_request_handler("tools/call", types.CallToolRequestParams, handle_call_tool)
    bridge_server.add_request_handler(
        "prompts/list", types.PaginatedRequestParams, handle_list_prompts
    )
    bridge_server.add_request_handler(
        "prompts/get", types.GetPromptRequestParams, handle_get_prompt
    )
    bridge_server.add_request_handler(
        "resources/list", types.PaginatedRequestParams, handle_list_resources
    )
    bridge_server.add_request_handler(
        "resources/templates/list", types.PaginatedRequestParams, handle_list_resource_templates
    )
    bridge_server.add_request_handler(
        "resources/read", types.ReadResourceRequestParams, handle_read_resource
    )

    init_opts = bridge_server.create_initialization_options(
        notification_options=NotificationOptions()
    )
    async with stdio_server() as (local_read, local_write):
        await bridge_server.run(local_read, local_write, init_opts)


@app.command()
def bridge(
    url: Annotated[
        str,
        typer.Option(
            "--url",
            envvar="AGENTCONNECT_URL",
            help="Remote AgentConnect Streamable HTTP /mcp endpoint",
        ),
    ] = "http://127.0.0.1:8765/mcp",
    token: Annotated[
        str | None,
        typer.Option("--token", envvar="AGENTCONNECT_TOKEN", help="Bearer JWT token"),
    ] = None,
) -> None:
    """Bridge a stdio-only local coding agent (Claude Desktop, Gemini Desktop, etc.) to a Hub."""
    asyncio.run(_run_stdio_bridge(url, token))


def _resolve_cli_command(use_uvx: bool, repo_url: str) -> tuple[str, list[str]]:
    if use_uvx:
        return "uvx", ["--from", f"git+{repo_url}", "agentconnect"]
    exe = shutil.which("agentconnect")
    if exe:
        return exe, []
    return sys.executable, ["-m", "agentconnect.cli.main"]


@app.command()
def init(
    user: Annotated[str, typer.Option("--user", "-u", help="Engineer username (e.g. alex)")],
    agent: Annotated[str, typer.Option("--agent", help="Agent identifier")] = "",
    client: Annotated[
        ClientTarget,
        typer.Option(
            "--client",
            help="Target: claude, claude-web, cursor, gemini, gemini-web, codex, stdio-dev",
        ),
    ] = ClientTarget.CLAUDE,
    url: Annotated[
        str, typer.Option("--url", help="Team Hub MCP URL")
    ] = "http://127.0.0.1:8765/mcp",
    workspace: Annotated[str, typer.Option("--workspace", help="Workspace ID")] = "team-default",
    write_env: Annotated[
        bool,
        typer.Option("--write-env", help="Create .env with a fresh secret key if absent"),
    ] = False,
    uvx: Annotated[
        bool,
        typer.Option("--uvx", help="Generate zero-clone uvx config pulling from GitHub"),
    ] = False,
    repo_url: Annotated[
        str,
        typer.Option("--repo-url", help="GitHub repo URL used with --uvx"),
    ] = "https://github.com/PROGRAMMER-DUMMY/agentconnect",
    out: Annotated[
        Path | None, typer.Option("--out", help="Optional path to write client JSON")
    ] = None,
) -> None:
    """Generate workspace secret config, agent-scoped JWT, and desktop client MCP config."""
    env_path = Path(".env")
    if write_env and not env_path.exists():
        secret = secrets.token_urlsafe(32)
        env_path.write_text(
            f"AGENTCONNECT_WORKSPACE_ID={workspace}\n"
            "AGENTCONNECT_AUTH_MODE=token\n"
            f"AGENTCONNECT_SECRET_KEY={secret}\n"
            "AGENTCONNECT_SQLITE_PATH=./.agentconnect/agentconnect.db\n",
            encoding="utf-8",
        )
        console.print(f"[green]Created {env_path}[/green]")

    settings = _load_settings(workspace_id=workspace)
    try:
        settings.ensure_persistent_secret()
    except ValueError as exc:
        console.print(f"[red]Secret key error:[/red] {exc}")
        raise typer.Exit(1) from exc

    agent_id = agent.strip() or f"agent-{user}-01"
    # Issue agent MCP tokens strictly without human:confirm so agents cannot self-approve.
    tok = issue_access_token(
        settings,
        user_id=user,
        agent_id=agent_id,
        workspace_id=workspace,
        scopes=["agent:read", "agent:write"],
    )

    cmd, base_args = _resolve_cli_command(uvx, repo_url)
    abs_db = str(settings.sqlite_path.resolve())

    if client == ClientTarget.STDIO_DEV:
        snippet: dict[str, Any] = {
            "mcpServers": {
                "agentconnect": {
                    "command": cmd,
                    "args": [*base_args, "serve", "--transport", "stdio"],
                    "env": {
                        "AGENTCONNECT_AUTH_MODE": "dev",
                        "AGENTCONNECT_USER": user,
                        "AGENTCONNECT_AGENT": agent_id,
                        "AGENTCONNECT_WORKSPACE_ID": workspace,
                        "AGENTCONNECT_SQLITE_PATH": abs_db,
                    },
                }
            }
        }
    elif client in (ClientTarget.CLAUDE_WEB, ClientTarget.GEMINI_WEB):
        mcp_url = url.rstrip("/")
        if not mcp_url.endswith("/mcp"):
            mcp_url = f"{mcp_url}/mcp"
        base_url = mcp_url.removesuffix("/mcp")
        if mcp_url.startswith("http://"):
            console.print(
                "[yellow]Warning:[/yellow] Claude Web & Gemini Web require a public https:// URL "
                "(e.g. via `agentconnect tunnel` or Cloud Run/reverse proxy)."
            )
        as_meta_url = f"{base_url}/.well-known/oauth-authorization-server"
        snippet = {
            "connector": client.value,
            "mcpServerUrl": mcp_url,
            "oauthProtectedResourceMetadata": f"{base_url}/.well-known/oauth-protected-resource",
            "oauthAuthorizationServerMetadata": as_meta_url,
            "authFlow": "OAuth 2.1 + PKCE + Dynamic Client Registration",
            "oauthApprovalToken": tok,
            "setupSteps": (
                [
                    "Open https://claude.ai -> Settings -> Connectors -> Add custom connector",
                    f"Paste MCP URL: {mcp_url}",
                    "When prompted to authorize, paste oauthApprovalToken on /oauth/consent",
                ]
                if client == ClientTarget.CLAUDE_WEB
                else [
                    "Open https://gemini.google.com -> Settings -> Connected Apps -> Custom Apps",
                    f"Paste MCP URL: {mcp_url}",
                    "When prompted to authorize, paste oauthApprovalToken on /oauth/consent",
                ]
            ),
        }
    elif client in (ClientTarget.CURSOR, ClientTarget.GEMINI):
        snippet = {
            "mcpServers": {
                "agentconnect": {
                    "url": url,
                    "headers": {"Authorization": f"Bearer {tok}"},
                }
            }
        }
    else:
        # Works cleanly for Claude Desktop, Claude Code, Codex, and stdio-first MCP clients.
        snippet = {
            "mcpServers": {
                "agentconnect": {
                    "command": cmd,
                    "args": [*base_args, "bridge", "--url", url],
                    "env": {"AGENTCONNECT_TOKEN": tok},
                }
            }
        }

    rendered = json.dumps(snippet, indent=2)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered + "\n", encoding="utf-8")
        console.print(f"[green]Wrote {client.value} MCP config to {out}[/green]")
    else:
        console.print(Panel(rendered, title=f"MCP Config ({client.value})"))
        console.print(
            "[dim]Human actions use a separate human:confirm token via CLI or Web Dashboard.[/dim]"
        )


@token_app.command("create")
def token_create(
    user: Annotated[str, typer.Option("--user", "-u", help="Username subject (sub)")],
    agent: Annotated[str, typer.Option("--agent", help="Agent ID")] = "",
    workspace: Annotated[str, typer.Option("--workspace", help="Workspace ID")] = "team-default",
    groups: Annotated[str, typer.Option("--groups", help="Comma-separated ACL groups")] = "",
    scopes: Annotated[
        str, typer.Option("--scopes", help="Comma-separated RBAC scopes")
    ] = "agent:read,agent:write",
    ttl_days: Annotated[int, typer.Option("--ttl-days", help="Token lifetime in days")] = 30,
) -> None:
    """Issue a signed JWT bearer token for an engineer, agent, or CI runner."""
    settings = _load_settings(workspace_id=workspace)
    try:
        settings.ensure_persistent_secret()
    except ValueError as exc:
        console.print(f"[red]Secret key error:[/red] {exc}")
        raise typer.Exit(1) from exc

    try:
        requested_scopes = CreateTokenRequest.validate_scopes(
            [s.strip() for s in scopes.split(",") if s.strip()]
        )
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="--scopes") from exc
    tok = issue_access_token(
        settings,
        user_id=user,
        agent_id=agent or f"agent-{user}-01",
        workspace_id=workspace,
        groups=[g.strip() for g in groups.split(",") if g.strip()],
        scopes=requested_scopes,
        ttl_seconds=ttl_days * 86400,
    )
    typer.echo(tok)


@token_app.command("revoke")
def token_revoke(
    jti: Annotated[str, typer.Argument(help="Token ID (jti)")],
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", jti):
        raise typer.BadParameter("Provide the token ID (jti) only")
    with _local_service(sqlite_path=sqlite_path) as (_, service):
        service.store.put_oauth_record(NS_REVOKED_JTI, jti, {"revoked": True})
    typer.echo(f"Revoked token {jti}")


@app.command()
def diff(
    goal_id: Annotated[str, typer.Argument(help="Goal ID (e.g. GOAL-XXXXXXXXXX)")],
    user: Annotated[str | None, typer.Option("--user", "-u", help="Caller username")] = None,
    url: Annotated[
        str | None,
        typer.Option("--url", envvar="AGENTCONNECT_URL", help="Optional remote Hub URL"),
    ] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Display the side-by-side Constraint & Human Opinion Diff for a Goal."""
    if url:
        with _RemoteHubClient(url, token, user) as hub:
            data = hub.request("GET", f"/api/v1/goals/{goal_id}/diff")
    else:
        try:
            with _local_service(sqlite_path=sqlite_path) as (cfg, service):
                data = service.compare_goal(
                    _cli_principal(cfg, user or "local-dev"), goal_id
                ).model_dump(mode="json")
        except Exception as exc:  # noqa: BLE001
            console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(1) from exc

    console.print(
        f"\n[bold cyan]{data['goal_title']}[/bold cyan] "
        f"([dim]{data['goal_id']} · {data['goal_status']} · rev {data['goal_revision']}[/dim])"
    )
    if data["potential_conflicts"]:
        console.print("[bold red]Conflicts & Tensions:[/bold red]")
        for item in data["potential_conflicts"]:
            console.print(f"  - {item}")

    tbl = Table(title="Contributor Proposals & Human Opinions")
    tbl.add_column("Author")
    tbl.add_column("State")
    tbl.add_column("Proposed Option")
    tbl.add_column("Agent-Relayed Opinion")
    for p in data["proposals"]:
        tbl.add_row(
            f"{p['author_user']} ({p['artifact_id']})",
            p["verification_state"],
            p.get("proposed_option") or "-",
            p.get("human_opinion") or "-",
        )
    console.print(tbl)

    if data.get("human_opinions"):
        console.print("[bold green]Direct Human Opinions:[/bold green]")
        for op in data["human_opinions"]:
            console.print(f"  - {op['user_id']}: {op['opinion']}")

    if data["open_questions"]:
        console.print("[bold yellow]Open Questions:[/bold yellow]")
        for q in data["open_questions"]:
            console.print(f"  ? {q}")


@app.command()
def confirm(
    artifact_id: Annotated[str, typer.Argument(help="Artifact ID (e.g. ART-XXXXXXXXXX)")],
    user: Annotated[
        str | None, typer.Option("--user", "-u", help="Confirming principal (local mode)")
    ] = None,
    state: Annotated[
        VerificationState,
        typer.Option("--state", help="HUMAN_CONFIRMED or CI_VERIFIED"),
    ] = VerificationState.HUMAN_CONFIRMED,
    expected_revision: Annotated[
        int | None, typer.Option("--expected-revision", help="Optional artifact revision")
    ] = None,
    url: Annotated[
        str | None, typer.Option("--url", envvar="AGENTCONNECT_URL", help="Remote Hub URL")
    ] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Promote an AGENT_HYPOTHESIS artifact to HUMAN_CONFIRMED or CI_VERIFIED."""
    if url:
        with _RemoteHubClient(url, token, user) as hub:
            art = hub.request(
                "POST",
                f"/api/v1/artifacts/{artifact_id}/confirm",
                json={"target_state": state.value, "expected_revision": expected_revision},
            )
    else:
        if not user:
            raise typer.BadParameter("--user is required when running locally without --url")
        try:
            with _local_service(sqlite_path=sqlite_path) as (cfg, service):
                art = service.confirm_artifact(
                    _cli_principal(cfg, user),
                    artifact_id=artifact_id,
                    target_state=state,
                    expected_revision=expected_revision,
                ).model_dump(mode="json")
        except Exception as exc:  # noqa: BLE001
            console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(1) from exc

    console.print(
        f"[green]Confirmed[/green] {art['artifact_id']} -> {art['verification_state']} "
        f"by {art['confirmed_by']}"
    )


@app.command("opinions")
def set_opinion(
    goal_id: Annotated[str, typer.Argument(help="Goal ID")],
    opinion: Annotated[str, typer.Option("--opinion", "-o", help="Your human opinion")],
    preferred: Annotated[str | None, typer.Option("--preferred", help="Preferred option")] = None,
    user: Annotated[str | None, typer.Option("--user", "-u", help="Human username")] = None,
    url: Annotated[str | None, typer.Option("--url", envvar="AGENTCONNECT_URL")] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Record a human-authenticated stance directly on a Goal."""
    if url:
        with _RemoteHubClient(url, token, user) as hub:
            saved = hub.request(
                "POST",
                f"/api/v1/goals/{goal_id}/opinions",
                json={"opinion": opinion, "preferred_option": preferred},
            )
    else:
        if not user:
            raise typer.BadParameter("--user is required locally without --url")
        try:
            with _local_service(sqlite_path=sqlite_path) as (cfg, service):
                saved = service.set_human_opinion(
                    _cli_principal(cfg, user),
                    goal_id=goal_id,
                    opinion=opinion,
                    preferred_option=preferred,
                ).model_dump(mode="json")
        except Exception as exc:  # noqa: BLE001
            console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(1) from exc

    console.print(f"[green]Saved opinion[/green] {saved['opinion_id']} for {saved['goal_id']}")


@app.command()
def decide(
    goal_id: Annotated[str, typer.Argument(help="Goal ID (e.g. GOAL-XXXXXXXXXX)")],
    summary: Annotated[str, typer.Option("--summary", "-s", help="Concise decision summary")],
    rationale: Annotated[str, typer.Option("--rationale", "-r", help="Engineering rationale")],
    user: Annotated[
        str | None, typer.Option("--user", "-u", help="Deciding human username (local mode)")
    ] = None,
    constraint: Annotated[
        list[str] | None, typer.Option("--constraint", "-c", help="Binding constraint")
    ] = None,
    reject: Annotated[list[str] | None, typer.Option("--reject", help="Rejected option")] = None,
    resolve_question: Annotated[
        list[str] | None,
        typer.Option("--resolve-question", help="Resolved Q=A pair"),
    ] = None,
    status: Annotated[
        GoalStatus | None, typer.Option("--status", help="Optional new Goal status")
    ] = None,
    expected_revision: Annotated[
        int | None, typer.Option("--expected-revision", help="Optional Goal revision check")
    ] = None,
    url: Annotated[
        str | None, typer.Option("--url", envvar="AGENTCONNECT_URL", help="Remote Hub URL")
    ] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Record a HUMAN_CONFIRMED decision delta so all local agents sync post-meeting."""
    constraints_list = constraint or []
    rejected_list = reject or []
    resolved_map: dict[str, str] = {}
    for pair in resolve_question or []:
        if "=" not in pair:
            raise typer.BadParameter("--resolve-question entries must use 'question=answer' format")
        q, a = pair.split("=", 1)
        resolved_map[q.strip()] = a.strip()

    if url:
        with _RemoteHubClient(url, token, user) as hub:
            dec = hub.request(
                "POST",
                f"/api/v1/goals/{goal_id}/decisions",
                json={
                    "decision_summary": summary,
                    "rationale": rationale,
                    "accepted_constraints": constraints_list,
                    "rejected_options": rejected_list,
                    "resolved_questions": resolved_map,
                    "new_goal_status": status.value if status else None,
                    "expected_revision": expected_revision,
                },
            )
    else:
        if not user:
            raise typer.BadParameter("--user is required when running locally without --url")
        try:
            with _local_service(sqlite_path=sqlite_path) as (cfg, service):
                dec = service.record_human_decision(
                    _cli_principal(cfg, user),
                    goal_id=goal_id,
                    decision_summary=summary,
                    rationale=rationale,
                    accepted_constraints=constraints_list,
                    rejected_options=rejected_list,
                    resolved_questions=resolved_map,
                    new_goal_status=status,
                    expected_revision=expected_revision,
                ).model_dump(mode="json")
        except Exception as exc:  # noqa: BLE001
            console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(1) from exc

    console.print(
        f"[green]Recorded decision[/green] {dec['decision_id']} for {dec['goal_id']} "
        f"(rev {dec['goal_revision']})"
    )


@app.command("confirm-decision")
def confirm_decision(
    decision_id: Annotated[str, typer.Argument(help="Pending Decision ID (DEC-...)")],
    user: Annotated[str | None, typer.Option("--user", "-u", help="Human username")] = None,
    approve: Annotated[bool, typer.Option("--approve/--reject")] = True,
    status: Annotated[GoalStatus | None, typer.Option("--status")] = GoalStatus.CONVERGED,
    url: Annotated[str | None, typer.Option("--url", envvar="AGENTCONNECT_URL")] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Confirm or reject a PENDING_HUMAN decision draft proposed via desktop chat."""
    if url:
        with _RemoteHubClient(url, token, user) as hub:
            dec = hub.request(
                "POST",
                f"/api/v1/decisions/{decision_id}/confirm",
                json={"approve": approve, "new_goal_status": status.value if status else None},
            )
    else:
        if not user:
            raise typer.BadParameter("--user is required locally without --url")
        try:
            with _local_service(sqlite_path=sqlite_path) as (cfg, service):
                dec = service.confirm_decision(
                    _cli_principal(cfg, user),
                    decision_id=decision_id,
                    approve=approve,
                    new_goal_status=status,
                ).model_dump(mode="json")
        except Exception as exc:  # noqa: BLE001
            console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(1) from exc

    console.print(
        f"[green]Decision {dec['decision_id']}[/green] -> {dec['status']} "
        f"(rev {dec['goal_revision']})"
    )


@app.command("ingest-call")
def ingest_call(
    transcript_file: Annotated[
        Path, typer.Argument(help="Local Zoom/Teams .vtt, .srt, or transcript .txt file")
    ],
    goal_id: Annotated[str | None, typer.Option("--goal", "-g", help="Existing Goal ID")] = None,
    title: Annotated[str | None, typer.Option("--title", help="Goal title (new goal)")] = None,
    external_ref: Annotated[
        str | None, typer.Option("--ref", help="External meeting ref (e.g. zoom://...)")
    ] = None,
    user: Annotated[str | None, typer.Option("--user", "-u", help="Human username")] = None,
    url: Annotated[str | None, typer.Option("--url", envvar="AGENTCONNECT_URL")] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Parse & scrub a Zoom/Teams transcript locally and stage a PENDING_HUMAN draft."""
    if not transcript_file.exists():
        console.print(f"[red]Transcript file not found:[/red] {transcript_file}")
        raise typer.Exit(1)
    raw_text = transcript_file.read_text(encoding="utf-8", errors="replace")
    if url:
        with _RemoteHubClient(url, token, user) as hub:
            endpoint = (
                f"/api/v1/goals/{goal_id}/transcript" if goal_id else "/api/v1/transcripts/ingest"
            )
            res = hub.request(
                "POST",
                endpoint,
                json={
                    "transcript_text": raw_text,
                    "title": title,
                    "external_ref": external_ref or transcript_file.name,
                },
            )
    else:
        if not user:
            raise typer.BadParameter("--user is required locally without --url")
        try:
            with _local_service(sqlite_path=sqlite_path) as (cfg, service):
                res = service.ingest_call_transcript(
                    _cli_principal(cfg, user),
                    transcript_text=raw_text,
                    goal_id=goal_id,
                    title=title,
                    external_ref=external_ref or transcript_file.name,
                )
        except Exception as exc:  # noqa: BLE001
            console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(1) from exc

    goal_obj = res["goal"]
    dec_obj = res["decision"]
    console.print(
        f"[green]Staged call alignment[/green] {goal_obj['goal_id']} "
        f"(artifact {res['artifact']['artifact_id']}, "
        f"draft {dec_obj['decision_id']} -> PENDING_HUMAN)"
    )
    console.print(f"Confirm URL: {res['confirm_url']}")
    if res.get("asr_warnings"):
        console.print("[yellow]Check ASR quotes before confirming:[/yellow]")
        for warn in res["asr_warnings"][:5]:
            console.print(f"  - {warn}")


@app.command("resolve-grant")
def resolve_grant(
    grant_id: Annotated[str, typer.Argument(help="Grant ID (e.g. GRT-XXXXXXXXXX)")],
    user: Annotated[
        str | None, typer.Option("--user", "-u", help="Granter username (local mode)")
    ] = None,
    approve: Annotated[
        bool, typer.Option("--approve/--deny", help="Approve or deny clarification")
    ] = True,
    extract: Annotated[
        str | None,
        typer.Option("--extract", "-e", help="Sanitized snippet (required on approve)"),
    ] = None,
    url: Annotated[str | None, typer.Option("--url", envvar="AGENTCONNECT_URL")] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Approve (with scrubbed snippet) or deny a pending clarification grant."""
    if url:
        with _RemoteHubClient(url, token, user) as hub:
            gr = hub.request(
                "POST",
                f"/api/v1/grants/{grant_id}/resolve",
                json={"approve": approve, "response_extract": extract},
            )
    else:
        if not user:
            raise typer.BadParameter("--user is required when running locally without --url")
        try:
            with _local_service(sqlite_path=sqlite_path) as (cfg, service):
                gr = service.resolve_clarification_grant(
                    _cli_principal(cfg, user),
                    grant_id=grant_id,
                    approve=approve,
                    response_extract=extract,
                ).model_dump(mode="json")
        except Exception as exc:  # noqa: BLE001
            console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(1) from exc

    console.print(f"[green]Grant {gr['grant_id']}[/green] -> {gr['status']}")


@app.command()
def seed(
    user: Annotated[str, typer.Option("--user", "-u", help="Owner username")] = "seeder",
    adr_dir: Annotated[
        Path | None, typer.Option("--adr-dir", help="Local markdown ADR directory")
    ] = None,
    github_repo: Annotated[
        str | None, typer.Option("--github-repo", help="GitHub owner/repo")
    ] = None,
    github_token: Annotated[
        str | None, typer.Option("--github-token", envvar="GITHUB_TOKEN")
    ] = None,
    url: Annotated[
        str | None, typer.Option("--url", envvar="AGENTCONNECT_URL", help="Remote Hub URL")
    ] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Seed the Goal Board from local ADRs or GitHub PRs/Issues to prevent cold start."""
    if not adr_dir and not github_repo:
        raise typer.BadParameter("Provide at least one of --adr-dir or --github-repo")

    if url:
        with _RemoteHubClient(url, token, user) as hub:
            out = hub.request(
                "POST",
                "/api/v1/seed",
                json={
                    "adr_dir": str(adr_dir) if adr_dir else None,
                    "github_repo": github_repo,
                    "github_token": github_token,
                },
            )
        console.print(f"[green]Seeded {out['seeded_count']} goals[/green]: {out['goals']}")
        return

    try:
        with _local_service(sqlite_path=sqlite_path) as (cfg, service):
            principal = _cli_principal(cfg, user)
            seeded = []
            if adr_dir:
                seeded.extend(seed_from_markdown_dir(service, principal, adr_dir))
            if github_repo:
                seeded.extend(
                    fetch_and_seed_github_repo(
                        service, principal, github_repo, github_token=github_token
                    )
                )
        console.print(
            f"[green]Seeded {len(seeded)} goals[/green]: {[r.goal.goal_id for r in seeded]}"
        )
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Seeder error:[/red] {exc}")
        raise typer.Exit(1) from exc


@app.command()
def watch(
    user: Annotated[str | None, typer.Option("--user", "-u", help="Watch scoped events")] = None,
    interval: Annotated[float, typer.Option("--interval", help="Polling interval seconds")] = 5.0,
    once: Annotated[
        bool, typer.Option("--once", help="Print current events once and exit")
    ] = False,
    url: Annotated[
        str | None, typer.Option("--url", envvar="AGENTCONNECT_URL", help="Remote Hub URL")
    ] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Watch async team notifications (conflicts, decisions, clarification requests)."""
    seen: set[str] = set()

    if url:
        with _RemoteHubClient(url, token, user) as hub:
            while True:
                try:
                    events = hub.request_raw("GET", "/api/v1/events")["events"]
                    for evt in reversed(events):
                        eid = evt["event_id"]
                        if eid not in seen:
                            seen.add(eid)
                            console.print(
                                f"[cyan]{evt['created_at']}[/cyan] [{evt['event_type']}] "
                                f"goal={evt['goal_id']} actor={evt['actor_user']} "
                                f"payload={evt['payload']}"
                            )
                except _TransientHubError as exc:
                    console.print(f"[yellow]{exc}[/yellow]")
                    if once:
                        raise typer.Exit(1) from exc
                if once:
                    break
                time.sleep(interval)
        return

    if not user:
        raise typer.BadParameter("--user is required when watching local SQLite store")
    with _local_service(sqlite_path=sqlite_path) as (cfg, service):
        principal = _cli_principal(cfg, user)
        while True:
            events = [e.model_dump(mode="json") for e in service.poll_events(principal, limit=25)]
            for evt in reversed(events):
                eid = evt["event_id"]
                if eid not in seen:
                    seen.add(eid)
                    console.print(
                        f"[cyan]{evt['created_at']}[/cyan] [{evt['event_type']}] "
                        f"goal={evt['goal_id']} actor={evt['actor_user']} payload={evt['payload']}"
                    )
            if once:
                break
            time.sleep(interval)


@oauth_app.command("list")
def oauth_list(
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """List dynamically registered OAuth 2.1 clients and active refresh sessions."""
    now = utc_now()
    with _local_service(sqlite_path=sqlite_path) as (_cfg, service):
        clients = service.store.list_oauth_records("oauth_client", limit=100)
        sessions = service.store.list_oauth_records("oauth_refresh", now=now, limit=100)

    c_table = Table(title="Registered OAuth Clients")
    c_table.add_column("Client ID")
    c_table.add_column("Name")
    c_table.add_column("Redirect URIs")
    c_table.add_column("Auth Method")
    for key, payload, _exp in clients:
        uris = ", ".join(str(u) for u in (payload.get("redirect_uris") or [])[:2])
        c_table.add_row(
            key,
            str(payload.get("client_name") or ""),
            uris,
            str(payload.get("token_endpoint_auth_method") or ""),
        )
    console.print(c_table)

    s_table = Table(title="Active OAuth Refresh Sessions")
    s_table.add_column("Session Key")
    s_table.add_column("User")
    s_table.add_column("Agent")
    s_table.add_column("Client ID")
    s_table.add_column("Scopes")
    s_table.add_column("Expires At")
    for key, payload, exp in sessions:
        principal = payload.get("principal") or {}
        s_table.add_row(
            key[:12],
            str(principal.get("user_id") or payload.get("subject") or ""),
            str(principal.get("agent_id") or ""),
            str(payload.get("client_id") or ""),
            " ".join(str(s) for s in (payload.get("scopes") or [])),
            exp.isoformat() if exp else "",
        )
    console.print(s_table)


@oauth_app.command("revoke")
def oauth_revoke(
    target: Annotated[
        str | None,
        typer.Argument(help="Client ID or session key prefix to revoke"),
    ] = None,
    all_expired: Annotated[
        bool, typer.Option("--all-expired", help="Purge expired OAuth records")
    ] = False,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Revoke registered OAuth clients, refresh sessions, or expired OAuth state."""
    if not target and not all_expired:
        raise typer.BadParameter("Provide a client/session ID or pass --all-expired")

    now = utc_now()
    with _local_service(sqlite_path=sqlite_path) as (_cfg, service):
        if all_expired:
            removed = service.store.purge_retention(now)
            console.print(f"[green]Purged {removed} expired retention/OAuth record(s).[/green]")
            if not target:
                return

        assert target is not None
        revoked_clients = 0
        revoked_sessions = 0
        for key, _payload, _exp in service.store.list_oauth_records("oauth_client", limit=500):
            if key == target or key.startswith(target):
                if service.store.consume_oauth_record("oauth_client", key) is not None:
                    revoked_clients += 1
        for key, payload, _exp in service.store.list_oauth_records("oauth_refresh", limit=500):
            cid = str(payload.get("client_id") or "")
            if key == target or key.startswith(target) or cid == target or cid.startswith(target):
                if service.store.consume_oauth_record("oauth_refresh", key) is not None:
                    revoked_sessions += 1

    if revoked_clients == 0 and revoked_sessions == 0:
        console.print(f"[red]No matching OAuth client or session found for '{target}'.[/red]")
        raise typer.Exit(1)
    console.print(
        f"[green]Revoked {revoked_clients} client(s) "
        f"and {revoked_sessions} refresh session(s).[/green]"
    )


@app.command()
def doctor(
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON output")] = False,
) -> None:
    """Check storage, secret key, SSO, tunnel, OAuth, and webhook integration readiness."""
    with _local_service(sqlite_path=sqlite_path) as (cfg, service):
        storage_ok = True
        try:
            service.store.ping()
        except Exception:  # noqa: BLE001
            storage_ok = False
        clients = service.store.list_oauth_records("oauth_client", limit=500)
        sessions = service.store.list_oauth_records("oauth_refresh", now=utc_now(), limit=500)
        outbox = service.store.get_outbox_stats(cfg.workspace_id)

    report: dict[str, Any] = {
        "workspace_id": cfg.workspace_id,
        "auth_mode": cfg.auth_mode,
        "persistent_secret_configured": not cfg._ephemeral_secret,
        "storage_backend": cfg.storage_backend,
        "storage_ready": storage_ok,
        "public_url": cfg.public_url or None,
        "tunnel_token_configured": bool(cfg.tunnel_token.strip()),
        "oauth_enabled": cfg.oauth_enabled,
        "oauth_clients_count": len(clients),
        "oauth_active_sessions_count": len(sessions),
        "sso_enabled": cfg.is_sso_enabled(),
        "sso_provider": cfg.sso_provider or None,
        "sso_allowlist_configured": bool(
            cfg.parsed_sso_allowed_users()
            or cfg.parsed_sso_allowed_domains()
            or cfg.sso_allow_any_user
        ),
        "channels": {
            "slack_outbound": bool(cfg.slack_webhook_url.strip()),
            "slack_inbound": bool(cfg.slack_signing_secret.strip()),
            "teams_outbound": bool(cfg.teams_webhook_url.strip()),
            "discord_outbound": bool(cfg.discord_webhook_url.strip()),
            "github_inbound": bool(cfg.github_webhook_secret.strip()),
            "generic_webhooks_count": len(cfg.parsed_webhook_urls()),
        },
        "outbox": outbox,
    }
    if as_json:
        typer.echo(json.dumps(report, indent=2))
        return

    table = Table(title="AgentConnect Readiness Doctor")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Details")
    table.add_row(
        "Storage",
        "OK" if storage_ok else "FAIL",
        f"{cfg.storage_backend} ({cfg.sqlite_path})",
    )
    table.add_row(
        "Secret Key",
        "OK" if report["persistent_secret_configured"] else "WARN",
        "configured" if report["persistent_secret_configured"] else "ephemeral (set in .env)",
    )
    table.add_row(
        "Public HTTPS / Tunnel",
        "OK" if cfg.public_url else "LOCAL",
        cfg.public_url or "quick trycloudflare.com on `agentconnect tunnel`",
    )
    table.add_row(
        "Browser SSO",
        "ON" if cfg.is_sso_enabled() else "OFF (JWT token paste)",
        cfg.sso_provider or "none",
    )
    table.add_row(
        "OAuth Connectors",
        f"{len(clients)} client(s)",
        f"{len(sessions)} active refresh session(s)",
    )
    table.add_row(
        "Integrations & Outbox",
        "OK" if outbox.get("DEAD_LETTER", 0) == 0 else "WARN",
        f"slack={report['channels']['slack_outbound']} "
        f"github={report['channels']['github_inbound']} "
        f"outbox P:{outbox.get('PENDING', 0)} D:{outbox.get('DELIVERED', 0)} "
        f"DLQ:{outbox.get('DEAD_LETTER', 0)}",
    )
    console.print(table)


def main() -> None:
    """Console script entry point."""
    app()


if __name__ == "__main__":
    main()
