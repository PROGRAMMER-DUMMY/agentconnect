"""AgentConnect CLI: serve, bridge, init, token, diff, confirm, decide, seed, watch."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import time
from pathlib import Path
from typing import Annotated, Any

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
from agentconnect.models import CallerPrincipal, GoalStatus, VerificationState
from agentconnect.security.auth import issue_access_token
from agentconnect.seeders.importer import fetch_and_seed_github_repo, seed_from_markdown_dir
from agentconnect.server.mcp_app import build_store, create_http_app, create_mcp_server

app = typer.Typer(
    name="agentconnect",
    help="Two-tier meta-context control plane for isolated Human + Agent workflows.",
    no_args_is_help=True,
)
token_app = typer.Typer(help="Issue scoped JWT tokens for teammates and CI.")
app.add_typer(token_app, name="token")

console = Console()


def _load_settings(
    sqlite_path: Path | None = None,
    auth_mode: str | None = None,
    workspace_id: str | None = None,
) -> Settings:
    settings = Settings()
    updates: dict[str, Any] = {}
    if sqlite_path is not None:
        updates["sqlite_path"] = sqlite_path
    if auth_mode is not None:
        updates["auth_mode"] = auth_mode
    if workspace_id is not None:
        updates["workspace_id"] = workspace_id
    return settings.model_copy(update=updates) if updates else settings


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


def _remote_headers(token: str | None) -> dict[str, str]:
    tok = token or os.getenv("AGENTCONNECT_TOKEN")
    if not tok:
        raise typer.BadParameter("Remote --url requires --token or AGENTCONNECT_TOKEN env var")
    return {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}


@app.command()
def serve(
    transport: Annotated[
        str, typer.Option("--transport", "-t", help="Transport: http or stdio")
    ] = "http",
    host: Annotated[str, typer.Option("--host", help="Bind host for HTTP server")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", "-p", help="Bind port for HTTP server")] = 8765,
    sqlite_path: Annotated[
        Path | None, typer.Option("--sqlite-path", help="SQLite DB file path")
    ] = None,
    auth_mode: Annotated[
        str | None, typer.Option("--auth-mode", help="Auth mode: token or dev")
    ] = None,
) -> None:
    """Start the AgentConnect MCP server (Streamable HTTP + Web Dashboard, or stdio)."""
    cfg = _load_settings(sqlite_path=sqlite_path, auth_mode=auth_mode).model_copy(
        update={"host": host, "port": port}
    )
    if transport == "stdio":
        mcp, _ = create_mcp_server(cfg)
        asyncio.run(mcp.run_stdio_async())
        return
    if transport != "http":
        raise typer.BadParameter("transport must be 'http' or 'stdio'")

    asgi_app = create_http_app(cfg)
    console.print(
        f"[bold cyan]AgentConnect[/bold cyan] listening on http://{host}:{port} "
        f"(MCP: /mcp, Dashboard: /, auth={cfg.auth_mode}, backend={cfg.storage_backend})"
    )
    uvicorn.run(asgi_app, host=host, port=port, log_level="info")


async def _run_stdio_bridge(url: str, token: str | None) -> None:
    headers: dict[str, str] = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    http_client = httpx2.AsyncClient(headers=headers, timeout=60.0)
    async with http_client:
        async with streamable_http_client(url, http_client=http_client) as (
            remote_read,
            remote_write,
        ):
            async with ClientSession(remote_read, remote_write) as remote:
                init_res = await remote.initialize()
                bridge_server: Server[Any] = Server(
                    name="agentconnect-bridge",
                    version="0.1.0",
                    instructions=init_res.instructions,
                )

                async def handle_list_tools(
                    _ctx: Any, _params: types.PaginatedRequestParams
                ) -> types.ListToolsResult:
                    return await remote.list_tools()

                async def handle_call_tool(
                    _ctx: Any, params: types.CallToolRequestParams
                ) -> types.CallToolResult:
                    return await remote.call_tool(params.name, arguments=params.arguments or {})

                bridge_server.add_request_handler(
                    "tools/list", types.PaginatedRequestParams, handle_list_tools
                )
                bridge_server.add_request_handler(
                    "tools/call", types.CallToolRequestParams, handle_call_tool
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
    """Bridge a stdio-only local coding agent (Claude Code, Gemini CLI, etc.) to a Team Hub."""
    asyncio.run(_run_stdio_bridge(url, token))


@app.command()
def init(
    user: Annotated[str, typer.Option("--user", "-u", help="Engineer username (e.g. atharva)")],
    agent: Annotated[str, typer.Option("--agent", help="Agent identifier")] = "",
    client: Annotated[
        str,
        typer.Option("--client", help="Client target: claude, cursor, gemini, stdio-dev"),
    ] = "claude",
    url: Annotated[
        str, typer.Option("--url", help="Team Hub MCP URL")
    ] = "http://127.0.0.1:8765/mcp",
    workspace: Annotated[str, typer.Option("--workspace", help="Workspace ID")] = "team-default",
    write_env: Annotated[
        bool,
        typer.Option("--write-env", help="Create .env with a fresh secret key if absent"),
    ] = False,
    out: Annotated[
        Path | None, typer.Option("--out", help="Optional path to write client JSON")
    ] = None,
) -> None:
    """Generate workspace secret config, user JWT, and client MCP configuration snippet."""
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
    agent_id = agent.strip() or f"agent-{user}-01"
    tok = issue_access_token(
        settings,
        user_id=user,
        agent_id=agent_id,
        workspace_id=workspace,
        scopes=["agent:read", "agent:write", "human:confirm"],
    )

    if client == "stdio-dev":
        snippet: dict[str, Any] = {
            "mcpServers": {
                "agentconnect": {
                    "command": "agentconnect",
                    "args": ["serve", "--transport", "stdio"],
                    "env": {
                        "AGENTCONNECT_AUTH_MODE": "dev",
                        "AGENTCONNECT_USER": user,
                        "AGENTCONNECT_AGENT": agent_id,
                        "AGENTCONNECT_WORKSPACE_ID": workspace,
                    },
                }
            }
        }
    elif client == "cursor":
        snippet = {
            "mcpServers": {
                "agentconnect": {
                    "url": url,
                    "headers": {"Authorization": f"Bearer {tok}"},
                }
            }
        }
    else:
        snippet = {
            "mcpServers": {
                "agentconnect": {
                    "command": "agentconnect",
                    "args": ["bridge", "--url", url],
                    "env": {"AGENTCONNECT_TOKEN": tok},
                }
            }
        }

    rendered = json.dumps(snippet, indent=2)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered + "\n", encoding="utf-8")
        console.print(f"[green]Wrote {client} MCP config to {out}[/green]")
    else:
        console.print(Panel(rendered, title=f"MCP Config ({client})"))
        console.print(
            "[dim]Tip: copy integrations/system_prompt.md into your global instructions.[/dim]"
        )


@token_app.command("create")
def token_create(
    user: Annotated[str, typer.Option("--user", "-u", help="Username subject (sub)")],
    agent: Annotated[str, typer.Option("--agent", help="Agent ID")] = "",
    workspace: Annotated[str, typer.Option("--workspace", help="Workspace ID")] = "team-default",
    groups: Annotated[str, typer.Option("--groups", help="Comma-separated ACL groups")] = "",
    scopes: Annotated[
        str, typer.Option("--scopes", help="Comma-separated RBAC scopes")
    ] = "agent:read,agent:write,human:confirm",
    ttl_days: Annotated[int, typer.Option("--ttl-days", help="Token lifetime in days")] = 30,
) -> None:
    """Issue a signed JWT bearer token for an engineer, agent, or CI runner."""
    settings = _load_settings(workspace_id=workspace)
    tok = issue_access_token(
        settings,
        user_id=user,
        agent_id=agent or f"agent-{user}-01",
        workspace_id=workspace,
        groups=[g.strip() for g in groups.split(",") if g.strip()],
        scopes=[s.strip() for s in scopes.split(",") if s.strip()],
        ttl_seconds=ttl_days * 86400,
    )
    typer.echo(tok)


@app.command()
def diff(
    goal_id: Annotated[str, typer.Argument(help="Goal ID (e.g. GOAL-XXXXXXXX)")],
    user: Annotated[str, typer.Option("--user", "-u", help="Caller username")] = "local-dev",
    url: Annotated[str | None, typer.Option("--url", help="Optional remote Hub base URL")] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Display the side-by-side Constraint & Human Opinion Diff for a Goal."""
    if url:
        base = url.rstrip("/").removesuffix("/mcp")
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(f"{base}/api/v1/goals/{goal_id}/diff", headers=_remote_headers(token))
            resp.raise_for_status()
            data = resp.json()
    else:
        cfg = _load_settings(sqlite_path=sqlite_path)
        service = AgentConnectService(build_store(cfg), cfg)
        data = service.compare_goal(_cli_principal(cfg, user), goal_id).model_dump(mode="json")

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
    tbl.add_column("Human Opinion")
    for p in data["proposals"]:
        tbl.add_row(
            f"{p['author_user']} ({p['artifact_id']})",
            p["verification_state"],
            p.get("proposed_option") or "-",
            p.get("human_opinion") or "-",
        )
    console.print(tbl)

    if data["open_questions"]:
        console.print("[bold yellow]Open Questions:[/bold yellow]")
        for q in data["open_questions"]:
            console.print(f"  ? {q}")


@app.command()
def confirm(
    artifact_id: Annotated[str, typer.Argument(help="Artifact ID (e.g. ART-XXXXXXXX)")],
    user: Annotated[str, typer.Option("--user", "-u", help="Confirming human or CI principal")],
    state: Annotated[
        VerificationState,
        typer.Option("--state", help="HUMAN_CONFIRMED or CI_VERIFIED"),
    ] = VerificationState.HUMAN_CONFIRMED,
    url: Annotated[str | None, typer.Option("--url", help="Optional remote Hub base URL")] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Promote an AGENT_HYPOTHESIS artifact to HUMAN_CONFIRMED or CI_VERIFIED."""
    if url:
        base = url.rstrip("/").removesuffix("/mcp")
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                f"{base}/api/v1/artifacts/{artifact_id}/confirm",
                headers=_remote_headers(token),
                json={"target_state": state.value},
            )
            resp.raise_for_status()
            art = resp.json()
    else:
        cfg = _load_settings(sqlite_path=sqlite_path)
        service = AgentConnectService(build_store(cfg), cfg)
        art = service.confirm_artifact(
            _cli_principal(cfg, user), artifact_id=artifact_id, target_state=state
        ).model_dump(mode="json")

    console.print(
        f"[green]Confirmed[/green] {art['artifact_id']} -> {art['verification_state']} "
        f"by {art['confirmed_by']}"
    )


@app.command()
def decide(
    goal_id: Annotated[str, typer.Argument(help="Goal ID (e.g. GOAL-XXXXXXXX)")],
    user: Annotated[str, typer.Option("--user", "-u", help="Deciding human username")],
    summary: Annotated[str, typer.Option("--summary", "-s", help="Concise decision summary")],
    rationale: Annotated[str, typer.Option("--rationale", "-r", help="Engineering rationale")],
    constraint: Annotated[
        list[str] | None, typer.Option("--constraint", "-c", help="Binding constraint")
    ] = None,
    reject: Annotated[list[str] | None, typer.Option("--reject", help="Rejected option")] = None,
    status: Annotated[
        GoalStatus | None, typer.Option("--status", help="Optional new Goal status")
    ] = None,
    url: Annotated[str | None, typer.Option("--url", help="Optional remote Hub base URL")] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Record a HUMAN_CONFIRMED decision delta so all local agents sync post-meeting."""
    constraints_list = constraint or []
    rejected_list = reject or []
    if url:
        base = url.rstrip("/").removesuffix("/mcp")
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                f"{base}/api/v1/goals/{goal_id}/decisions",
                headers=_remote_headers(token),
                json={
                    "decision_summary": summary,
                    "rationale": rationale,
                    "accepted_constraints": constraints_list,
                    "rejected_options": rejected_list,
                    "new_goal_status": status.value if status else None,
                },
            )
            resp.raise_for_status()
            dec = resp.json()
    else:
        cfg = _load_settings(sqlite_path=sqlite_path)
        service = AgentConnectService(build_store(cfg), cfg)
        dec = service.record_human_decision(
            _cli_principal(cfg, user),
            goal_id=goal_id,
            decision_summary=summary,
            rationale=rationale,
            accepted_constraints=constraints_list,
            rejected_options=rejected_list,
            new_goal_status=status,
        ).model_dump(mode="json")

    console.print(
        f"[green]Recorded decision[/green] {dec['decision_id']} for {dec['goal_id']} "
        f"(rev {dec['goal_revision']})"
    )


@app.command("resolve-grant")
def resolve_grant(
    grant_id: Annotated[str, typer.Argument(help="Grant ID (e.g. GRT-XXXXXXXX)")],
    user: Annotated[str, typer.Option("--user", "-u", help="Granter username")],
    approve: Annotated[
        bool, typer.Option("--approve/--deny", help="Approve or deny clarification")
    ] = True,
    extract: Annotated[
        str | None,
        typer.Option("--extract", "-e", help="Sanitized snippet (required on approve)"),
    ] = None,
    url: Annotated[str | None, typer.Option("--url")] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Approve (with scrubbed snippet) or deny a pending clarification grant."""
    if url:
        base = url.rstrip("/").removesuffix("/mcp")
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                f"{base}/api/v1/grants/{grant_id}/resolve",
                headers=_remote_headers(token),
                json={"approve": approve, "response_extract": extract},
            )
            resp.raise_for_status()
            gr = resp.json()
    else:
        cfg = _load_settings(sqlite_path=sqlite_path)
        service = AgentConnectService(build_store(cfg), cfg)
        gr = service.resolve_clarification_grant(
            _cli_principal(cfg, user),
            grant_id=grant_id,
            approve=approve,
            response_extract=extract,
        ).model_dump(mode="json")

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
    url: Annotated[str | None, typer.Option("--url", help="Optional remote Hub base URL")] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Seed the Goal Board from local ADRs or GitHub PRs/Issues to prevent cold start."""
    if not adr_dir and not github_repo:
        raise typer.BadParameter("Provide at least one of --adr-dir or --github-repo")

    if url:
        base = url.rstrip("/").removesuffix("/mcp")
        with httpx.Client(timeout=15.0) as client:
            resp = client.post(
                f"{base}/api/v1/seed",
                headers=_remote_headers(token),
                json={
                    "adr_dir": str(adr_dir) if adr_dir else None,
                    "github_repo": github_repo,
                    "github_token": github_token,
                },
            )
            resp.raise_for_status()
            out = resp.json()
        console.print(f"[green]Seeded {out['seeded_count']} goals[/green]: {out['goals']}")
        return

    cfg = _load_settings(sqlite_path=sqlite_path)
    service = AgentConnectService(build_store(cfg), cfg)
    principal = _cli_principal(cfg, user)
    seeded = []
    if adr_dir:
        seeded.extend(seed_from_markdown_dir(service, principal, adr_dir))
    if github_repo:
        seeded.extend(
            fetch_and_seed_github_repo(service, principal, github_repo, github_token=github_token)
        )
    console.print(f"[green]Seeded {len(seeded)} goals[/green]: {[r.goal.goal_id for r in seeded]}")


@app.command()
def watch(
    user: Annotated[str, typer.Option("--user", "-u", help="Watch scoped events for user")],
    interval: Annotated[float, typer.Option("--interval", help="Polling interval seconds")] = 5.0,
    once: Annotated[
        bool, typer.Option("--once", help="Print current events once and exit")
    ] = False,
    url: Annotated[str | None, typer.Option("--url", help="Optional remote Hub base URL")] = None,
    token: Annotated[str | None, typer.Option("--token", envvar="AGENTCONNECT_TOKEN")] = None,
    sqlite_path: Annotated[Path | None, typer.Option("--sqlite-path")] = None,
) -> None:
    """Watch async team notifications (conflicts, decisions, clarification requests)."""
    seen: set[str] = set()
    cfg = _load_settings(sqlite_path=sqlite_path)
    service = None if url else AgentConnectService(build_store(cfg), cfg)

    while True:
        if url:
            base = url.rstrip("/").removesuffix("/mcp")
            with httpx.Client(timeout=10.0) as client:
                resp = client.get(f"{base}/api/v1/events", headers=_remote_headers(token))
                resp.raise_for_status()
                events = resp.json()["events"]
        else:
            assert service is not None
            events = [
                e.model_dump(mode="json")
                for e in service.poll_events(_cli_principal(cfg, user), limit=25)
            ]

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


def main() -> None:
    """Console script entry point."""
    app()


if __name__ == "__main__":
    main()
