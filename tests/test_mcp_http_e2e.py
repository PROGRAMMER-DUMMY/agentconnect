"""Real Streamable HTTP MCP + REST API + Dashboard + CLI end-to-end tests."""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
from typing import Any

import httpx
import httpx2
import pytest
import uvicorn
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from typer.testing import CliRunner

from agentconnect.cli.main import app as cli_app
from agentconnect.config import Settings
from agentconnect.security.auth import issue_access_token
from agentconnect.server.mcp_app import create_http_app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _LiveHub:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.port = settings.port
        self.asgi_app = create_http_app(settings)
        self.config = uvicorn.Config(
            self.asgi_app,
            host="127.0.0.1",
            port=self.port,
            log_level="warning",
        )
        self.server = uvicorn.Server(self.config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> _LiveHub:
        self.thread.start()
        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                r = httpx.get(f"http://127.0.0.1:{self.port}/healthz", timeout=0.5)
                if r.status_code == 200:
                    return self
            except Exception:  # noqa: BLE001
                time.sleep(0.05)
        raise RuntimeError("Live AgentConnect server failed to become ready in time")

    def __exit__(self, *args: Any) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5.0)


@pytest.mark.asyncio
async def test_streamable_http_mcp_and_rest_authority_boundaries(tmp_path) -> None:
    port = _free_port()
    settings = Settings(
        sqlite_path=tmp_path / "e2e.db",
        secret_key="e2e-live-server-secret-32-bytes!!",
        host="127.0.0.1",
        port=port,
        auth_mode="token",
        workspace_id="team-e2e",
    )

    tok_a = issue_access_token(
        settings,
        user_id="atharva",
        agent_id="agent-atharva-01",
        scopes=["agent:read", "agent:write", "human:confirm"],
    )
    tok_p = issue_access_token(
        settings,
        user_id="pruthviraj",
        agent_id="agent-pruthviraj-01",
        scopes=["agent:read", "agent:write"],  # Deliberately no human:confirm
    )

    with _LiveHub(settings):
        base_url = f"http://127.0.0.1:{port}"
        mcp_url = f"{base_url}/mcp"

        # 1. Health, Ready, and Web Dashboard endpoints work.
        assert httpx.get(f"{base_url}/healthz").json()["status"] == "ok"
        assert httpx.get(f"{base_url}/readyz").json()["status"] == "ready"
        dash = httpx.get(f"{base_url}/")
        assert dash.status_code == 200
        assert "AgentConnect Control Plane" in dash.text

        # 2. Unauthenticated MCP call is rejected with 401.
        unauth = httpx.post(mcp_url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert unauth.status_code == 401

        # 3. Authenticated MCP session for Atharva over Streamable HTTP.
        async with httpx2.AsyncClient(
            headers={"Authorization": f"Bearer {tok_a}"}, timeout=15.0
        ) as client_a:
            async with streamable_http_client(mcp_url, http_client=client_a) as (r_a, w_a):
                async with ClientSession(r_a, w_a) as sess_a:
                    await sess_a.initialize()
                    tools_res = await sess_a.list_tools()
                    tool_names = {t.name for t in tools_res.tools}
                    assert {
                        "check_goals",
                        "publish_context",
                        "compare_goal",
                        "post_critique",
                        "get_decisions",
                        "request_clarification",
                        "poll_events",
                    }.issubset(tool_names)
                    # Authority invariant: no human confirmation tool is exposed via MCP!
                    assert "confirm_artifact" not in tool_names
                    assert "record_human_decision" not in tool_names

                    chk = await sess_a.call_tool("check_goals", {"query": "redis"})
                    chk_data = json.loads(chk.content[0].text)
                    pf_token = chk_data["preflight_token"]

                    pub = await sess_a.call_tool(
                        "publish_context",
                        {
                            "preflight_token": pf_token,
                            "artifact_type": "PROPOSAL",
                            "title": "Ad-serving cache eviction",
                            "domain_tags": ["redis", "ad-serving"],
                            "context": "64GB shard ceiling",
                            "constraints": ["Zero downtime"],
                            "proposed_option": "volatile-lfu",
                            "human_opinion": "Keep cluster simple",
                        },
                    )
                    assert not pub.is_error
                    pub_data = json.loads(pub.content[0].text)
                    goal_id = pub_data["goal"]["goal_id"]
                    assert pub_data["artifact"]["verification_state"] == "AGENT_HYPOTHESIS"

        # 4. Pruthviraj's MCP session reads diff & tries unauthorized human decision via REST.
        async with httpx2.AsyncClient(
            headers={"Authorization": f"Bearer {tok_p}"}, timeout=15.0
        ) as client_p:
            async with streamable_http_client(mcp_url, http_client=client_p) as (r_p, w_p):
                async with ClientSession(r_p, w_p) as sess_p:
                    await sess_p.initialize()
                    diff_res = await sess_p.call_tool("compare_goal", {"goal_id": goal_id})
                    diff_payload = json.loads(diff_res.content[0].text)
                    assert "<untrusted_meta_context" in diff_payload["framed_context"]
                    assert diff_payload["data"]["goal_id"] == goal_id

        # Pruthviraj lacks human:confirm -> HTTP 403.
        forbidden = httpx.post(
            f"{base_url}/api/v1/goals/{goal_id}/decisions",
            headers={"Authorization": f"Bearer {tok_p}"},
            json={"decision_summary": "Unauthorized", "rationale": "Should fail"},
        )
        assert forbidden.status_code == 403

        # Atharva (human:confirm) -> HTTP 201.
        created_dec = httpx.post(
            f"{base_url}/api/v1/goals/{goal_id}/decisions",
            headers={"Authorization": f"Bearer {tok_a}"},
            json={
                "decision_summary": "Use key-prefix isolation",
                "rationale": "Protects billing locks",
                "accepted_constraints": ["billing:* persistent"],
            },
        )
        assert created_dec.status_code == 201

        # 5. Pruthviraj pulls decision via MCP get_decisions.
        async with httpx2.AsyncClient(
            headers={"Authorization": f"Bearer {tok_p}"}, timeout=15.0
        ) as client_p2:
            async with streamable_http_client(mcp_url, http_client=client_p2) as (r_p2, w_p2):
                async with ClientSession(r_p2, w_p2) as sess_p2:
                    await sess_p2.initialize()
                    dec_res = await sess_p2.call_tool("get_decisions", {"goal_id": goal_id})
                    dec_payload = json.loads(dec_res.content[0].text)
                    assert len(dec_payload["data"]["decisions"]) == 1
                    assert (
                        dec_payload["data"]["decisions"][0]["decision_summary"]
                        == "Use key-prefix isolation"
                    )


def test_cli_init_token_seed_diff_confirm_decide_and_watch(tmp_path, monkeypatch) -> None:
    runner = CliRunner()
    db_path = tmp_path / "cli.db"
    adr_dir = tmp_path / "adrs"
    adr_dir.mkdir()
    (adr_dir / "001-redis.md").write_text(
        "# Redis Eviction Policy\n\nEvaluating volatile-lfu vs allkeys-lru.",
        encoding="utf-8",
    )

    monkeypatch.setenv("AGENTCONNECT_SECRET_KEY", "cli-test-secret-32-bytes-minimum!")

    out_cfg = tmp_path / "claude.json"
    res_init = runner.invoke(
        cli_app,
        ["init", "--user", "atharva", "--client", "claude", "--out", str(out_cfg)],
    )
    assert res_init.exit_code == 0
    parsed = json.loads(out_cfg.read_text(encoding="utf-8"))
    assert "agentconnect" in parsed["mcpServers"]

    res_tok = runner.invoke(cli_app, ["token", "create", "--user", "pruthviraj"])
    assert res_tok.exit_code == 0
    assert len(res_tok.stdout.strip().split(".")) == 3

    res_seed = runner.invoke(
        cli_app,
        ["seed", "--user", "atharva", "--adr-dir", str(adr_dir), "--sqlite-path", str(db_path)],
    )
    assert res_seed.exit_code == 0
    assert "Seeded 1 goals" in res_seed.stdout

    # Extract GOAL ID from seed output.
    goal_id = res_seed.stdout.split("GOAL-")[1].split("'")[0]
    goal_full = f"GOAL-{goal_id}"

    res_diff = runner.invoke(
        cli_app, ["diff", goal_full, "--user", "atharva", "--sqlite-path", str(db_path)]
    )
    assert res_diff.exit_code == 0
    assert "Redis Eviction Policy" in res_diff.stdout

    res_dec = runner.invoke(
        cli_app,
        [
            "decide",
            goal_full,
            "--user",
            "atharva",
            "--summary",
            "Use key-prefix isolation",
            "--rationale",
            "Verified with billing team",
            "--sqlite-path",
            str(db_path),
        ],
    )
    assert res_dec.exit_code == 0
    assert "Recorded decision" in res_dec.stdout

    res_watch = runner.invoke(
        cli_app,
        ["watch", "--user", "pruthviraj", "--once", "--sqlite-path", str(db_path)],
    )
    assert res_watch.exit_code == 0
    assert "DECISION_RECORDED" in res_watch.stdout


@pytest.mark.asyncio
async def test_stdio_bridge_connects_to_live_http_hub(tmp_path) -> None:
    port = _free_port()
    settings = Settings(
        sqlite_path=tmp_path / "bridge.db",
        secret_key="bridge-e2e-secret-32-bytes-long!!",
        host="127.0.0.1",
        port=port,
        auth_mode="token",
        workspace_id="team-bridge",
    )
    tok = issue_access_token(
        settings,
        user_id="atharva",
        agent_id="agent-stdio-bridge",
        scopes=["agent:read", "agent:write"],
    )

    with _LiveHub(settings):
        params = StdioServerParameters(
            command=sys.executable,
            args=[
                "-m",
                "agentconnect.cli.main",
                "bridge",
                "--url",
                f"http://127.0.0.1:{port}/mcp",
            ],
            env={"AGENTCONNECT_TOKEN": tok},
        )
        async with stdio_client(params) as (read_s, write_s):
            async with ClientSession(read_s, write_s) as sess:
                await sess.initialize()
                tools = await sess.list_tools()
                assert "check_goals" in {t.name for t in tools.tools}

                chk = await sess.call_tool("check_goals", {"query": "bridge"})
                pf = json.loads(chk.content[0].text)["preflight_token"]
                pub = await sess.call_tool(
                    "publish_context",
                    {
                        "preflight_token": pf,
                        "artifact_type": "PROBLEM_SPEC",
                        "title": "Stdio bridge smoke check",
                        "domain_tags": ["mcp", "bridge"],
                        "context": "Verified stdio proxy to remote HTTP hub",
                    },
                )
                assert not pub.is_error
                pub_json = json.loads(pub.content[0].text)
                assert pub_json["goal"]["owner_user"] == "atharva"
