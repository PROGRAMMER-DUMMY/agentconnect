"""E2E tests for Streamable HTTP MCP, prompts/resources, REST RBAC, middleware, and CLI."""

from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from queue import Queue
from typing import Any

import httpx
import httpx2
import mcp.types as types
import pytest
import uvicorn
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from typer.testing import CliRunner

from agentconnect.cli.main import _ResilientRemoteBridge
from agentconnect.cli.main import app as cli_app
from agentconnect.config import Settings
from agentconnect.integrations.review_client import send_response, verify_review
from agentconnect.security.auth import (
    issue_access_token,
    verify_access_token,
    verify_access_token_with_claims,
)
from agentconnect.server.mcp_app import create_http_app

_FRAMED_RE = re.compile(
    r'^<untrusted_meta_context nonce="(?P<n>[a-f0-9]+)" source="[^"]+">\n'
    r"SECURITY_NOTICE:[^\n]*\n(?P<body>.*)\n"
    r'</untrusted_meta_context nonce="(?P=n)">$',
    re.DOTALL,
)


def _unwrap_framed(raw_text: str) -> Any:
    match = _FRAMED_RE.match(raw_text.strip())
    assert match is not None, f"Payload missing valid <untrusted_meta_context> envelope: {raw_text}"
    return json.loads(match.group("body"))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def _live_hub(
    tmp_path: Path,
    *,
    auth_mode: str = "token",
    rate_limit_rpm: int = 1000,
    max_request_body_bytes: int = 1_048_576,
    allowed_adr_root: Path | None = None,
    allowed_hosts: str = "127.0.0.1,127.0.0.1:*,localhost,localhost:*",
    enable_dns_rebinding_protection: bool | None = None,
    secret_policy: str = "redact",
    github_webhook_secret: str = "",
    slack_signing_secret: str = "",
    start_background_worker: bool = False,
) -> Iterator[tuple[str, Settings]]:
    port = _free_port()
    db_path = tmp_path / f"hub_{port}.db"
    cfg = Settings(
        workspace_id="acme",
        host="127.0.0.1",
        port=port,
        auth_mode=auth_mode,  # type: ignore[arg-type]
        secret_key="e2e-super-secret-hmac-key-0123456789abcd",
        secret_policy=secret_policy,  # type: ignore[arg-type]
        sqlite_path=db_path,
        dashboard_base_url=f"http://127.0.0.1:{port}",
        rate_limit_rpm=rate_limit_rpm,
        max_request_body_bytes=max_request_body_bytes,
        allowed_adr_root=allowed_adr_root,
        allowed_hosts=allowed_hosts,
        enable_dns_rebinding_protection=enable_dns_rebinding_protection,
        github_webhook_secret=github_webhook_secret,
        slack_signing_secret=slack_signing_secret,
        webhook_worker_interval_seconds=0.3,
    )
    asgi_app = create_http_app(cfg, start_background_worker=start_background_worker)
    config = uvicorn.Config(asgi_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            r = httpx.get(f"{base_url}/healthz", timeout=0.5)
            if r.status_code == 200:
                break
        except Exception:
            pass
        time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=2)
        raise RuntimeError("Live hub server failed to become healthy within timeout")

    try:
        yield base_url, cfg
    finally:
        server.should_exit = True
        thread.join(timeout=5)


async def _mcp_call(
    mcp_url: str,
    token: str,
    fn: Any,
) -> Any:
    headers = {"Authorization": f"Bearer {token}"}
    async with httpx2.AsyncClient(headers=headers, timeout=10.0) as hc:
        async with streamable_http_client(mcp_url, http_client=hc) as (r, w):
            async with ClientSession(r, w) as session:
                await session.initialize()
                return await fn(session)


def test_streamable_http_mcp_prompts_resources_tool_errors_and_rest_rbac(tmp_path: Path) -> None:
    """Full Streamable HTTP MCP + prompts/resources + ToolError + REST authority & error codes."""
    adr_root = tmp_path / "adrs"
    adr_safe = adr_root / "team"
    adr_safe.mkdir(parents=True)
    (adr_safe / "001-cache.md").write_text(
        "# Shared Cache ADR\nUse tenant prefix.\n", encoding="utf-8"
    )
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    (outside_dir / "leak.md").write_text("# Outside\nShould never seed.\n", encoding="utf-8")

    with _live_hub(tmp_path, allowed_adr_root=adr_root) as (base_url, cfg):
        mcp_url = f"{base_url}/mcp"

        # 1. Health, ready, non-ASCII X-Request-ID safety, dashboard CSP (strict script-src) & JS
        health = httpx.get(
            f"{base_url}/healthz",
            headers=httpx.Headers([(b"x-request-id", b"bad-\xff-id")]),
        )
        assert health.status_code == 200
        assert health.headers["x-content-type-options"] == "nosniff"
        assert health.headers["x-frame-options"] == "DENY"
        assert health.headers.get("x-request-id") != "bad-\xff-id"
        assert len(health.headers["x-request-id"]) == 16

        ready = httpx.get(f"{base_url}/readyz")
        assert ready.status_code == 200
        assert ready.json()["status"] == "ready"

        dash = httpx.get(f"{base_url}/")
        assert dash.status_code == 200
        csp = dash.headers.get("content-security-policy", "")
        assert "script-src 'self';" in csp
        assert '<script src="/dashboard.js"></script>' in dash.text
        dash_js = httpx.get(f"{base_url}/dashboard.js")
        assert dash_js.status_code == 200
        assert "data-action" in dash_js.text

        # 2. Unauthenticated rejection & strict Host validation (421 on forged Host or non-port)
        assert httpx.get(f"{base_url}/api/v1/goals").status_code == 401
        assert (
            httpx.post(
                mcp_url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            ).status_code
            == 401
        )
        assert httpx.get(f"{base_url}/healthz", headers={"Host": "evil.example"}).status_code == 421
        assert (
            httpx.get(f"{base_url}/healthz", headers={"Host": "localhost:8765.evil"}).status_code
            == 421
        )

        # Issue tiered tokens
        alice_tok = issue_access_token(
            cfg,
            user_id="alice",
            agent_id="claude-desktop",
            workspace_id="acme",
            scopes=["agent:read", "agent:write"],
        )
        bob_tok = issue_access_token(
            cfg,
            user_id="bob",
            agent_id="gemini-desktop",
            workspace_id="acme",
            groups=["payments"],
            scopes=["agent:read", "agent:write"],
        )
        human_tok = issue_access_token(
            cfg,
            user_id="alice",
            agent_id="human-cli",
            workspace_id="acme",
            scopes=["agent:read", "agent:write", "human:confirm"],
        )
        bob_human_tok = issue_access_token(
            cfg,
            user_id="bob",
            agent_id="human-cli",
            workspace_id="acme",
            groups=["payments"],
            scopes=["agent:read", "agent:write", "human:confirm"],
        )
        seeder_tok = issue_access_token(
            cfg,
            user_id="token-mgr",
            agent_id="ops-cli",
            workspace_id="acme",
            scopes=["agent:read", "agent:write", "admin:seed", "admin:tokens"],
        )
        admin_tok = issue_access_token(
            cfg,
            user_id="superadmin",
            agent_id="root",
            workspace_id="acme",
            scopes=["admin:*"],
        )

        # 3. Admin wildcard works over /mcp + verify ToolAnnotations, Prompts, and Resources
        async def inspect_surface(session: ClientSession) -> dict[str, Any]:
            tools_res = await session.list_tools()
            prompts_res = await session.list_prompts()
            prompt_msg = await session.get_prompt("preflight-check", {"topic": "payments"})
            resources_res = await session.list_resources()
            templates_res = await session.list_resource_templates()
            inst_res = await session.read_resource("agentconnect://instructions")  # type: ignore[arg-type]
            return {
                "tools": {t.name: t.annotations for t in tools_res.tools},
                "prompts": [p.name for p in prompts_res.prompts],
                "prompt_text": prompt_msg.messages[0].content.text,  # type: ignore[union-attr]
                "resources": [str(r.uri) for r in resources_res.resources],
                "templates": [t.uri_template for t in templates_res.resource_templates],
                "instructions": inst_res.contents[0].text,  # type: ignore[union-attr]
            }

        surface = asyncio.run(_mcp_call(mcp_url, admin_tok, inspect_surface))
        assert {
            "check_goals",
            "publish_context",
            "compare_goal",
            "post_critique",
            "propose_decision",
            "get_decisions",
            "request_clarification",
            "poll_events",
        } <= set(surface["tools"])
        assert surface["tools"]["check_goals"].read_only_hint is False
        assert surface["tools"]["poll_events"].read_only_hint is False
        assert surface["tools"]["publish_context"].read_only_hint is False
        assert {"preflight-check", "share-my-take", "meeting-prep-diff", "sync-after-call"} <= set(
            surface["prompts"]
        )
        assert "check_goals" in surface["prompt_text"]
        assert "agentconnect://instructions" in surface["resources"]
        assert "agentconnect://goals/{goal_id}/diff" in surface["templates"]
        assert "AGENT_HYPOTHESIS" in surface["instructions"]
        assert "human_opinion" in surface["instructions"]
        assert "optional" in surface["instructions"]
        assert "expected_revision" in surface["instructions"]

        async def prompts_without_ids(session: ClientSession) -> None:
            for name, args in (
                ("share-my-take", {"topic": "redis"}),
                ("meeting-prep-diff", {}),
                ("sync-after-call", {"notes": "Use a Redis prefix for checkout."}),
            ):
                prompt = await session.get_prompt(name, args)
                content = prompt.messages[0].content
                assert isinstance(content, types.TextContent)
                assert "check_goals" in content.text
                if name == "share-my-take":
                    assert "optional" in content.text
                    assert "approval" in content.text

        asyncio.run(_mcp_call(mcp_url, alice_tok, prompts_without_ids))

        # 4. Alice runs preflight, publishes proposal, verifies ToolError & optimistic locks
        async def alice_workflow(session: ClientSession) -> dict[str, Any]:
            pf = await session.call_tool("check_goals", {"query": "rate limit"})
            assert not pf.is_error
            pf_data = json.loads(pf.content[0].text)  # type: ignore[union-attr]
            assert "goals" not in pf_data  # raw unframed copy removed
            _unwrap_framed(pf_data["goals_framed"])

            # Invalid preflight -> real MCP ToolError (is_error=True)
            bad_pf = await session.call_tool(
                "publish_context",
                {
                    "preflight_token": "not-a-valid-token",
                    "artifact_type": "PROBLEM_SPEC",
                    "title": "Bad",
                    "context": "Should fail",
                    "domain_tags": ["api"],
                },
            )
            assert bad_pf.is_error is True

            # Secret redaction under default secret_policy='redact'
            leak_res = await session.call_tool(
                "publish_context",
                {
                    "preflight_token": pf_data["preflight_token"],
                    "artifact_type": "PROBLEM_SPEC",
                    "title": "Leaked Token Note",
                    "context": "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234567890",
                    "domain_tags": ["api"],
                },
            )
            assert not leak_res.is_error
            leak_json = json.loads(leak_res.content[0].text)  # type: ignore[union-attr]
            assert "anthropic_or_openai_key" in leak_json["redactions_applied"]
            assert "[REDACTED:" in leak_json["artifact"]["structured_body"]["context"]

            # Valid publish with idempotency_key
            pub = await session.call_tool(
                "publish_context",
                {
                    "preflight_token": pf_data["preflight_token"],
                    "artifact_type": "PROPOSAL",
                    "title": "Checkout Rate Limit Architecture",
                    "summary": "Enforce Redis token bucket on checkout endpoints.",
                    "domain_tags": ["checkout", "redis"],
                    "context": "Traffic bursts hit payment worker timeouts.",
                    "constraints": ["Latency < 20ms"],
                    "proposed_option": "Envoy + Redis Lua sliding window",
                    "human_opinion": "Alice wants burst smoothing first.",
                    "idempotency_key": "idem-alice-1",
                },
            )
            assert not pub.is_error
            pub_json = json.loads(pub.content[0].text)  # type: ignore[union-attr]

            # Propose PENDING_HUMAN draft decision from MCP tool
            draft = await session.call_tool(
                "propose_decision",
                {
                    "goal_id": pub_json["goal"]["goal_id"],
                    "decision_summary": "Draft: Envoy + Redis Lua at 100 req/min",
                    "rationale": "Drafted in Claude chat after sync.",
                    "accepted_constraints": ["Latency < 20ms"],
                },
            )
            assert not draft.is_error
            draft_json = json.loads(draft.content[0].text)  # type: ignore[union-attr]
            assert draft_json["decision"]["status"] == "PENDING_HUMAN"
            assert "/?goal=" in draft_json["confirm_url"]

            # Read framed resources (agentconnect://goals + diff template) & verify ResourceError
            goals_res = await session.read_resource("agentconnect://goals")  # type: ignore[arg-type]
            goals_list = _unwrap_framed(goals_res.contents[0].text)  # type: ignore[union-attr]

            diff_res = await session.read_resource(
                f"agentconnect://goals/{pub_json['goal']['goal_id']}/diff"  # type: ignore[arg-type]
            )
            diff_res_json = _unwrap_framed(diff_res.contents[0].text)  # type: ignore[union-attr]
            assert diff_res_json["goal_id"] == pub_json["goal"]["goal_id"]

            await session.get_prompt("meeting-prep-diff", {"goal_id": pub_json["goal"]["goal_id"]})
            await session.get_prompt(
                "sync-after-call",
                {"goal_id": pub_json["goal"]["goal_id"], "notes": "Use prefix."},
            )

            with pytest.raises(MCPError):
                await session.read_resource("agentconnect://goals/GOAL-404/diff")  # type: ignore[arg-type]

            # Missing goal in compare_goal -> ToolError
            missing = await session.call_tool("compare_goal", {"goal_id": "GOAL-MISSING"})
            assert missing.is_error is True

            return {
                "goal_id": pub_json["goal"]["goal_id"],
                "artifact_id": pub_json["artifact"]["artifact_id"],
                "decision_id": draft_json["decision"]["decision_id"],
                "goals_list": goals_list,
            }

        wf = asyncio.run(_mcp_call(mcp_url, alice_tok, alice_workflow))
        goal_id = wf["goal_id"]
        art_id = wf["artifact_id"]
        dec_id = wf["decision_id"]
        assert any(g["goal_id"] == goal_id for g in wf["goals_list"])

        # 5. Stale expected_revision over MCP ToolError returns structured JSON conflict
        async def stale_update(session: ClientSession) -> types.CallToolResult:
            search = await session.call_tool("check_goals", {"query": "checkout"})
            result = json.loads(search.content[0].text)
            (match,) = _unwrap_framed(result["goals_framed"])
            target = {
                "preflight_token": result["preflight_token"],
                "goal_id": match["goal_id"],
                "expected_revision": match["revision"],
                "artifact_type": "VERIFICATION",
            }
            ok = await session.call_tool(
                "publish_context",
                {**target, "context": "Load test verified 50k RPS."},
            )
            assert not ok.is_error
            body = json.loads(ok.content[0].text)["artifact"]["structured_body"]
            assert body["human_opinion"] is None
            return await session.call_tool(
                "publish_context",
                {**target, "context": "Stale second write."},
            )

        stale_res = asyncio.run(_mcp_call(mcp_url, alice_tok, stale_update))
        assert stale_res.is_error is True
        stale_err_text = stale_res.content[0].text  # type: ignore[union-attr]
        conflict_payload = json.loads(stale_err_text[stale_err_text.index("{") :])
        assert conflict_payload["current_revision"] == 2
        assert conflict_payload["resource_id"] == goal_id
        assert "current_snapshot" not in conflict_payload
        snapshot = _unwrap_framed(conflict_payload["current_snapshot_framed"])
        assert snapshot["title"] == "Checkout Rate Limit Architecture"
        assert any(
            p["proposed_option"] == "Envoy + Redis Lua sliding window"
            for p in snapshot["latest_proposals"]
        )

        # 6. Bob posts critique & clarification request over MCP + framed compare_goal
        async def bob_workflow(session: ClientSession) -> dict[str, Any]:
            check = await session.call_tool("check_goals", {"query": "checkout"})
            similar = await session.call_tool(
                "publish_context",
                {
                    "preflight_token": json.loads(check.content[0].text)["preflight_token"],
                    "artifact_type": "PROBLEM_SPEC",
                    "title": "Checkout Rate Limit Redesign",
                    "domain_tags": ["checkout", "redis"],
                    "context": "Investigate alternate rate limits.",
                },
            )
            published = json.loads(similar.content[0].text)
            assert "similar_goals_warning" not in published
            matches = _unwrap_framed(published["similar_goals_warning_framed"])
            assert any(m["goal_id"] == goal_id and m["owner_user"] == "alice" for m in matches)

            cmp_res = await session.call_tool("compare_goal", {"goal_id": goal_id})
            diff_data = _unwrap_framed(cmp_res.content[0].text)  # type: ignore[union-attr]
            assert diff_data["goal_id"] == goal_id
            assert any(
                p["context"] == "Load test verified 50k RPS." and p["proposed_option"] is None
                for p in diff_data["proposals"]
            )

            crit = await session.call_tool(
                "post_critique",
                {
                    "goal_id": goal_id,
                    "artifact_id": art_id,
                    "kind": "CRITIQUE",
                    "evidence_ref": "loadtest/k6.js#L12",
                    "summary": "Redis Lua blocks single core above 40k RPS unless sharded.",
                    "proposed_alternative": "Use Redis Cluster hash tags",
                },
            )
            crit_json = json.loads(crit.content[0].text)  # type: ignore[union-attr]

            grant = await session.call_tool(
                "request_clarification",
                {
                    "goal_id": goal_id,
                    "artifact_id": art_id,
                    "question": "Which Redis Cluster key hash scheme?",
                    "reason": "Need alignment for sharding keys.",
                },
            )
            grant_json = _unwrap_framed(grant.content[0].text)  # type: ignore[union-attr]
            return {
                "critique_id": crit_json["critique"]["critique_id"],
                "grant_id": grant_json["grant_id"],
            }

        bob_wf = asyncio.run(_mcp_call(mcp_url, bob_tok, bob_workflow))

        # 7. REST authority boundaries & error status codes (400, 403, 404, 409, 415)
        alice_hdr = {"Authorization": f"Bearer {alice_tok}"}
        human_hdr = {"Authorization": f"Bearer {human_tok}"}
        bob_human_hdr = {"Authorization": f"Bearer {bob_human_tok}"}

        # 403: Agent cannot confirm artifacts, confirm decisions, record opinions, or resolve grants
        assert (
            httpx.post(
                f"{base_url}/api/v1/artifacts/{art_id}/confirm",
                headers=alice_hdr,
                json={"target_state": "HUMAN_CONFIRMED"},
            ).status_code
            == 403
        )
        assert (
            httpx.post(
                f"{base_url}/api/v1/decisions/{dec_id}/confirm",
                headers=alice_hdr,
                json={"approve": True},
            ).status_code
            == 403
        )
        assert (
            httpx.post(
                f"{base_url}/api/v1/goals/{goal_id}/opinions",
                headers=alice_hdr,
                json={"opinion": "Test"},
            ).status_code
            == 403
        )
        assert (
            httpx.post(
                f"{base_url}/api/v1/grants/{bob_wf['grant_id']}/resolve",
                headers=alice_hdr,
                json={"approve": False},
            ).status_code
            == 403
        )

        # 415: Non-JSON Content-Type rejected for CSRF defense
        assert (
            httpx.post(
                f"{base_url}/api/v1/decisions/{dec_id}/confirm",
                headers={**human_hdr, "Content-Type": "text/plain"},
                content=b'{"approve": true}',
            ).status_code
            == 415
        )

        # 400: Invalid Pydantic schema
        assert (
            httpx.post(
                f"{base_url}/api/v1/goals/{goal_id}/opinions",
                headers=human_hdr,
                json={"opinion": ""},
            ).status_code
            == 400
        )

        # 404: Non-existent resource
        assert (
            httpx.get(f"{base_url}/api/v1/goals/GOAL-NOPE/diff", headers=human_hdr).status_code
            == 404
        )

        # 409: Stale expected_revision on confirm & record decision
        assert (
            httpx.post(
                f"{base_url}/api/v1/artifacts/{art_id}/confirm",
                headers=human_hdr,
                json={"target_state": "HUMAN_CONFIRMED", "expected_revision": 99},
            ).status_code
            == 409
        )

        # Human approves decision, adds opinion, confirms artifact, acks critique, resolves grant
        op_r = httpx.post(
            f"{base_url}/api/v1/goals/{goal_id}/opinions",
            headers=human_hdr,
            json={"opinion": "Prefer sharded Redis Cluster.", "preferred_option": "Redis Cluster"},
        )
        assert op_r.status_code == 201

        conf_art = httpx.post(
            f"{base_url}/api/v1/artifacts/{art_id}/confirm",
            headers=human_hdr,
            json={"target_state": "HUMAN_CONFIRMED", "expected_revision": 1},
        )
        assert conf_art.status_code == 200
        assert conf_art.json()["verification_state"] == "HUMAN_CONFIRMED"

        assert (
            httpx.post(
                f"{base_url}/api/v1/critiques/{bob_wf['critique_id']}/acknowledge",
                headers={**human_hdr, "Content-Type": "text/plain"},
                content=b"{}",
            ).status_code
            == 415
        )
        ack_r = httpx.post(
            f"{base_url}/api/v1/critiques/{bob_wf['critique_id']}/acknowledge",
            headers=human_hdr,
            json={},
        )
        assert ack_r.status_code == 200
        assert ack_r.json()["status"] == "ACKNOWLEDGED"

        conf_dec = httpx.post(
            f"{base_url}/api/v1/decisions/{dec_id}/confirm",
            headers=human_hdr,
            json={"approve": True, "new_goal_status": "CONVERGED"},
        )
        assert conf_dec.status_code == 200
        assert conf_dec.json()["status"] == "HUMAN_CONFIRMED"

        # GET /api/v1/grants & non-granter (Bob) cannot approve Alice's grant; Alice CAN resolve
        grants_list = httpx.get(
            f"{base_url}/api/v1/grants", headers=human_hdr, params={"goal_id": goal_id}
        )
        assert grants_list.status_code == 200
        assert len(grants_list.json()["grants"]) == 1
        assert (
            httpx.post(
                f"{base_url}/api/v1/grants/{bob_wf['grant_id']}/resolve",
                headers=bob_human_hdr,
                json={"approve": True, "response_extract": "Attempt hijack"},
            ).status_code
            == 403
        )
        assert (
            httpx.post(
                f"{base_url}/api/v1/grants/{bob_wf['grant_id']}/resolve",
                headers=human_hdr,
                json={"approve": True, "response_extract": "Hash tag {tenant_id}"},
            ).status_code
            == 200
        )

        # Single-use grant consumption over MCP request_clarification
        async def consume_over_mcp(session: ClientSession) -> tuple[dict[str, Any], dict[str, Any]]:
            first = await session.call_tool(
                "request_clarification",
                {
                    "goal_id": goal_id,
                    "artifact_id": art_id,
                    "question": "Which Redis Cluster key hash scheme?",
                    "reason": "Consume extract once.",
                },
            )
            second = await session.call_tool(
                "request_clarification",
                {
                    "goal_id": goal_id,
                    "artifact_id": art_id,
                    "question": "Which Redis Cluster key hash scheme?",
                    "reason": "Re-request after consumed.",
                },
            )
            return (
                _unwrap_framed(first.content[0].text),  # type: ignore[union-attr]
                _unwrap_framed(second.content[0].text),  # type: ignore[union-attr]
            )

        g_consumed, g_fresh = asyncio.run(_mcp_call(mcp_url, bob_tok, consume_over_mcp))
        assert g_consumed["status"] == "CONSUMED"
        assert g_consumed["response_extract"] == "Hash tag {tenant_id}"
        assert g_fresh["status"] == "PENDING_CONSENT"
        assert g_fresh["response_extract"] is None

        # GET /api/v1/goals/{id}/decisions returns confirmed decision
        rest_decs = httpx.get(f"{base_url}/api/v1/goals/{goal_id}/decisions", headers=bob_human_hdr)
        assert rest_decs.status_code == 200
        assert len(rest_decs.json()["decisions"]) == 1

        # Reopen converged goal
        reopen_r = httpx.post(
            f"{base_url}/api/v1/goals/{goal_id}/reopen",
            headers=human_hdr,
            json={"reason": "Reopened for v2 sharding benchmarks"},
        )
        assert reopen_r.status_code == 200
        assert reopen_r.json()["status"] == "ACTIVE"

        # 8. Private goal ACL isolation on confirm_decision, audit filter, seed, & token minting
        # Create a PRIVATE_ONLY goal + pending decision for Alice
        async def create_private_goal(session: ClientSession) -> tuple[str, str]:
            pf_priv = json.loads(
                (await session.call_tool("check_goals", {"query": "secret"})).content[0].text
            )  # type: ignore[union-attr]
            pub_p = json.loads(
                (
                    await session.call_tool(
                        "publish_context",
                        {
                            "preflight_token": pf_priv["preflight_token"],
                            "artifact_type": "PROBLEM_SPEC",
                            "title": "Alice Private Key Rotation",
                            "context": "Internal secret rotation checklist.",
                            "domain_tags": ["security"],
                            "visibility": "PRIVATE_ONLY",
                        },
                    )
                )
                .content[0]
                .text  # type: ignore[union-attr]
            )
            dec_p = json.loads(
                (
                    await session.call_tool(
                        "propose_decision",
                        {
                            "goal_id": pub_p["goal"]["goal_id"],
                            "decision_summary": "Rotate weekly",
                            "rationale": "Zero downtime rotation",
                        },
                    )
                )
                .content[0]
                .text  # type: ignore[union-attr]
            )
            return pub_p["goal"]["goal_id"], dec_p["decision"]["decision_id"]

        priv_goal_id, priv_dec_id = asyncio.run(_mcp_call(mcp_url, alice_tok, create_private_goal))

        # Bob with human:confirm CANNOT confirm Alice's private decision (403)
        assert (
            httpx.post(
                f"{base_url}/api/v1/decisions/{priv_dec_id}/confirm",
                headers=bob_human_hdr,
                json={"approve": True},
            ).status_code
            == 403
        )

        # Audit log filters private goal records for Bob, shows them for Alice/admin
        bob_audit = httpx.get(f"{base_url}/api/v1/audit", headers=bob_human_hdr).json()["audit"]
        assert not any(a["resource_id"] == priv_goal_id for a in bob_audit)
        alice_audit = httpx.get(f"{base_url}/api/v1/audit", headers=human_hdr).json()["audit"]
        assert any(a["resource_id"] == priv_goal_id for a in alice_audit)

        # /api/v1/seed requires admin:seed and enforces allowed_adr_root
        assert (
            httpx.post(
                f"{base_url}/api/v1/seed", headers=human_hdr, json={"adr_dir": str(adr_safe)}
            ).status_code
            == 403
        )
        assert (
            httpx.post(
                f"{base_url}/api/v1/seed",
                headers={"Authorization": f"Bearer {seeder_tok}"},
                json={"adr_dir": str(outside_dir)},
            ).status_code
            == 403
        )
        assert (
            httpx.post(
                f"{base_url}/api/v1/seed",
                headers={"Authorization": f"Bearer {seeder_tok}"},
                json={},
            ).status_code
            == 400
        )
        seed_ok = httpx.post(
            f"{base_url}/api/v1/seed",
            headers={"Authorization": f"Bearer {seeder_tok}"},
            json={"adr_dir": str(adr_safe)},
        )
        assert seed_ok.status_code == 200
        assert seed_ok.json()["seeded_count"] == 1

        # /api/v1/tokens blocks privilege escalation and cross-workspace minting without admin:*
        assert (
            httpx.post(
                f"{base_url}/api/v1/tokens",
                headers={"Authorization": f"Bearer {seeder_tok}"},
                json={"user_id": "token-mgr", "scopes": ["human:confirm"]},
            ).status_code
            == 403
        )
        assert (
            httpx.post(
                f"{base_url}/api/v1/tokens",
                headers={"Authorization": f"Bearer {seeder_tok}"},
                json={"user_id": "token-mgr", "workspace_id": "other-ws", "scopes": ["agent:read"]},
            ).status_code
            == 403
        )
        mint_ok = httpx.post(
            f"{base_url}/api/v1/tokens",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"user_id": "carol", "scopes": ["agent:read"]},
        )
        assert mint_ok.status_code == 201
        assert "token" in mint_ok.json()

        # Agent pulls confirmed decision delta cleanly inside untrusted delimiters
        async def fetch_decisions(session: ClientSession) -> dict[str, Any]:
            r = await session.call_tool("get_decisions", {"goal_id": goal_id, "since_revision": 0})
            return _unwrap_framed(r.content[0].text)  # type: ignore[union-attr]

        decs_payload = asyncio.run(_mcp_call(mcp_url, bob_tok, fetch_decisions))
        assert decs_payload["authority_level"] == "HUMAN_CONFIRMED"
        assert len(decs_payload["decisions"]) == 1

        # Prometheus metrics reflect BOTH HTTP middleware + MCP tool invocations!
        metrics_text = httpx.get(f"{base_url}/metrics").text
        assert "agentconnect_http_requests_total" in metrics_text
        assert (
            'agentconnect_mcp_tool_calls_total{tool="publish_context",outcome="ok"}' in metrics_text
        )


def test_live_private_review_connector(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    inbox: Queue[dict[str, Any]] = Queue()
    key = "local-private-integration-test-key"

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            inbox.put(verify_review(raw, httpx.Headers(self.headers.items()), key))
            self.send_response(202)
            self.end_headers()

    with HTTPServer(("127.0.0.1", 0), Receiver) as receiver:
        config = {
            "kind": "generic",
            "users": {"alice": "member-1"},
            "secret": key,
            "url": f"http://127.0.0.1:{receiver.server_port}/reviews",
            "decisions": True,
        }
        monkeypatch.setenv("AGENTCONNECT_REVIEW_CONNECTORS", json.dumps({"internal": config}))
        monkeypatch.setenv("AGENTCONNECT_ALLOW_PRIVATE_WEBHOOKS", "true")
        for var in (
            "WEBHOOK_URLS",
            "SLACK_WEBHOOK_URL",
            "TEAMS_WEBHOOK_URL",
            "DISCORD_WEBHOOK_URL",
        ):
            monkeypatch.setenv("AGENTCONNECT_" + var, "")
        thread = threading.Thread(target=receiver.serve_forever, daemon=True)
        thread.start()
        try:
            with _live_hub(tmp_path, start_background_worker=True) as (url, cfg):

                def token(user):
                    return issue_access_token(
                        cfg, user_id=user, scopes=["agent:read", "agent:write"]
                    )

                async def call(user, name, args):
                    result = await _mcp_call(
                        f"{url}/mcp", token(user), lambda s: s.call_tool(name, args)
                    )
                    assert not result.is_error
                    text = result.content[0].text
                    return _unwrap_framed(text) if text.startswith("<") else json.loads(text)

                pf = asyncio.run(call("alice", "check_goals", {"query": "cache"}))
                pub = asyncio.run(
                    call(
                        "alice",
                        "publish_context",
                        {
                            "title": "Cache policy",
                            "artifact_type": "PROPOSAL",
                            "context": "Cache for five minutes.",
                            "preflight_token": pf["preflight_token"],
                        },
                    )
                )
                goal = {"goal_id": pub["goal"]["goal_id"]}
                question = {
                    **goal,
                    "artifact_id": pub["artifact"]["artifact_id"],
                    "question": "Where is stock checked?",
                    "reason": "Assess risk",
                }
                pending = asyncio.run(call("bob", "request_clarification", question))
                assert pending["private_review"] == "configured"
                notification = inbox.get(timeout=5)
                callback = f"{url}/api/v1/integrations/reviews/internal"
                with pytest.raises(PermissionError):
                    send_response(
                        callback, key, notification, authenticated_user="other", action="decline"
                    )
                assert (
                    send_response(
                        callback,
                        key,
                        notification,
                        authenticated_user="member-1",
                        action="reply",
                        reply="At checkout.",
                    )
                    == "APPROVED"
                )
                consumed = asyncio.run(call("bob", "request_clarification", question))
                assert consumed["response_extract"] == "At checkout."
                draft = asyncio.run(
                    call(
                        "bob",
                        "propose_decision",
                        {
                            **goal,
                            "decision_summary": "Bypass stock cache.",
                            "rationale": "Fresh reads.",
                        },
                    )
                )
                assert draft["private_review"] == "configured"
                assert (
                    send_response(
                        callback,
                        key,
                        inbox.get(timeout=5),
                        authenticated_user="member-1",
                        action="approve",
                    )
                    == "HUMAN_CONFIRMED"
                )
                decisions = asyncio.run(call("bob", "get_decisions", goal))["decisions"]
                assert decisions[0]["decided_by"] == "alice"
                assert decisions[0]["decision_id"] == draft["decision"]["decision_id"]
        finally:
            receiver.shutdown()
            thread.join(timeout=3)


def test_token_delegation_audit_and_cli_revocation(tmp_path: Path) -> None:
    runner = CliRunner()
    with _live_hub(tmp_path) as (base_url, cfg), httpx.Client(base_url=base_url) as client:
        manager = issue_access_token(
            cfg, user_id="alice", scopes=["admin:tokens", "agent:read"], groups=["web"]
        )
        auth = {"Authorization": f"Bearer {manager}"}
        request = {"user_id": "alice", "scopes": ["agent:read"], "groups": ["web"]}
        for override in ({"user_id": "bob"}, {"groups": ["web", "finance"]}):
            denied = client.post("/api/v1/tokens", headers=auth, json=request | override)
            assert denied.status_code == 403

        admin = issue_access_token(cfg, user_id="root", scopes=["admin:*"])
        root = {"Authorization": f"Bearer {admin}"}
        unknown = request | {"scopes": ["agent:typo"]}
        assert client.post("/api/v1/tokens", headers=root, json=unknown).status_code == 400
        cli_args = ["token", "create", "--user", "alice", "--scopes", "agent:typo"]
        env = {"AGENTCONNECT_SECRET_KEY": cfg.secret_key}
        bad = runner.invoke(cli_app, cli_args, env=env)
        assert bad.exit_code != 0 and "agent:typo" in bad.output

        minted = client.post("/api/v1/tokens", headers=auth, json=request)
        assert minted.status_code == 201
        token = minted.json()["token"]
        principal, claims = verify_access_token_with_claims(token, cfg)
        assert principal.groups == ["web"]
        jti = claims["jti"]
        assert minted.json()["jti"] == jti
        assert jti and jti != verify_access_token_with_claims(manager, cfg)[1]["jti"]
        records = client.get("/api/v1/audit", headers=root).json()["audit"]
        assert any(r["action"] == "ISSUE_TOKEN" and r["details"]["jti"] == jti for r in records)

        bearer = {"Authorization": f"Bearer {token}"}
        assert client.get("/api/v1/goals", headers=bearer).status_code == 200
        args = ["token", "revoke", jti, "--sqlite-path", str(cfg.sqlite_path)]
        revoked = runner.invoke(cli_app, args, env=env)
        assert revoked.exit_code == 0, revoked.output
        assert client.get("/api/v1/goals", headers=bearer).status_code == 401
        assert client.post("/mcp", headers=bearer, json={}).status_code == 401
        assert client.get("/api/v1/goals", headers=auth).status_code == 200


def test_middleware_413_payload_limit_and_429_rate_limit(tmp_path: Path) -> None:
    """ASGI middleware enforces body caps (incl. chunked), rate limits, and worker lifespan."""
    with _live_hub(
        tmp_path,
        auth_mode="dev",
        rate_limit_rpm=3,
        max_request_body_bytes=64,
        start_background_worker=True,
    ) as (base_url, _cfg):
        dev_hdr = {"X-AgentConnect-User": "devuser"}

        # First POST with Content-Length > 64 -> 413
        big_resp = httpx.post(
            f"{base_url}/api/v1/goals/GOAL-1/opinions",
            headers=dev_hdr,
            json={"opinion": "X" * 200},
        )
        assert big_resp.status_code == 413

        # Streaming chunked POST WITHOUT Content-Length > 64 -> still HTTP 413 across REST & /mcp
        def _chunked_stream() -> Iterator[bytes]:
            for _ in range(8):
                yield b'{"x":"abcdefghij"}'

        chunked_rest = httpx.post(
            f"{base_url}/api/v1/goals/GOAL-1/opinions",
            headers={**dev_hdr, "Content-Type": "application/json"},
            content=_chunked_stream(),
        )
        assert chunked_rest.status_code == 413

        chunked_mcp = httpx.post(
            f"{base_url}/mcp",
            headers={**dev_hdr, "Content-Type": "application/json"},
            content=_chunked_stream(),
        )
        assert chunked_mcp.status_code == 413

        # 3 requests within RPM=3 succeed, 4th returns 429
        statuses = [
            httpx.get(f"{base_url}/api/v1/goals", headers=dev_hdr).status_code for _ in range(4)
        ]
        assert statuses[:3] == [200, 200, 200]
        assert statuses[3] == 429

        # Loopback works, non-loopback dev bind refuses
        bad_cfg = Settings(auth_mode="dev", host="0.0.0.0", secret_key="unused-in-dev-mode")
        with pytest.raises(RuntimeError, match="Refusing to bind auth_mode='dev'"):
            create_http_app(bad_cfg, start_background_worker=False)


def test_http_integrations_reject_policy_and_live_demo_e2e(tmp_path: Path) -> None:
    """Test real HTTP webhook routes, reject policy ToolError, and live_demo.py smoke flow."""
    import hashlib
    import hmac
    import importlib.util

    demo_path = Path(__file__).resolve().parents[1] / "examples" / "live_demo.py"
    spec = importlib.util.spec_from_file_location("live_demo_mod", demo_path)
    assert spec is not None and spec.loader is not None
    demo_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo_mod)
    run_demo = demo_mod.run_demo

    with _live_hub(
        tmp_path,
        secret_policy="reject",
        github_webhook_secret="gh_http_sec",
        slack_signing_secret="slack_http_sec",
    ) as (base_url, cfg):
        # Secret policy 'reject' emits real MCP ToolError (is_error=True) over Streamable HTTP
        tok = issue_access_token(
            cfg,
            user_id="alice",
            agent_id="claude",
            workspace_id="acme",
            scopes=["agent:read", "agent:write"],
        )

        async def check_reject(session: ClientSession) -> bool:
            pf = json.loads(
                (await session.call_tool("check_goals", {"query": "sec"})).content[0].text
            )  # type: ignore[union-attr]
            leak = await session.call_tool(
                "publish_context",
                {
                    "preflight_token": pf["preflight_token"],
                    "artifact_type": "PROBLEM_SPEC",
                    "title": "Reject policy test",
                    "context": "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234567890",
                    "domain_tags": ["sec"],
                },
            )
            return bool(leak.is_error)

        assert asyncio.run(_mcp_call(f"{base_url}/mcp", tok, check_reject)) is True

        # HTTP GitHub webhook without X-GitHub-Delivery still stops replay!
        gh_body = json.dumps(
            {
                "action": "opened",
                "repository": {"full_name": "acme/web"},
                "sender": {"login": "alice"},
                "pull_request": {
                    "number": 7,
                    "labels": [{"name": "agentconnect"}],
                    "title": "Add HTTP webhook test",
                    "html_url": "https://github.com/acme/web/pull/7",
                },
            }
        ).encode("utf-8")
        gh_sig = "sha256=" + hmac.new(b"gh_http_sec", gh_body, hashlib.sha256).hexdigest()
        r1 = httpx.post(
            f"{base_url}/api/v1/integrations/github/webhook",
            content=gh_body,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": gh_sig,
            },
        )
        assert r1.status_code == 200
        assert r1.json()["status"] == "seeded"

        r_replay = httpx.post(
            f"{base_url}/api/v1/integrations/github/webhook",
            content=gh_body,
            headers={
                "Content-Type": "application/json",
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": gh_sig,
            },
        )
        assert r_replay.status_code == 200
        assert r_replay.json() == {"status": "duplicate"}

        # HTTP Slack /command
        ts_now = str(int(time.time()))
        slack_body = b"team_id=T1&user_id=U1&text=list"
        slack_sig = (
            "v0="
            + hmac.new(
                b"slack_http_sec", f"v0:{ts_now}:".encode() + slack_body, hashlib.sha256
            ).hexdigest()
        )
        sl_resp = httpx.post(
            f"{base_url}/api/v1/integrations/slack/command",
            content=slack_body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "X-Slack-Request-Timestamp": ts_now,
                "X-Slack-Signature": slack_sig,
            },
        )
        assert sl_resp.status_code == 200
        assert "Add HTTP webhook test" in sl_resp.json()["text"]

        # Live demo runs cleanly end-to-end against live hub
        asyncio.run(run_demo(base_url, cfg))


def test_resilient_stdio_bridge_retries_and_proxies_live_hub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Resilient bridge retries failures, forwards tools/prompts/resources, and catches errors."""
    # Unit test transient reconnect in _ResilientRemoteBridge
    calls = 0

    class _FakeSession:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeSession:
            return self

        async def __aexit__(self, *args: Any) -> None:
            pass

        async def initialize(self) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("transient disconnect")

    class _FakeHttp:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeHttp:
            return self

        async def __aexit__(self, *args: Any) -> None:
            pass

    @contextmanager
    def _fake_stream(*args: Any, **kwargs: Any) -> Iterator[tuple[Any, Any]]:
        yield (None, None)

    class _AsyncFakeStream:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> tuple[Any, Any]:
            return (None, None)

        async def __aexit__(self, *args: Any) -> None:
            pass

    import agentconnect.cli.main as cli_mod

    monkeypatch.setattr(cli_mod.httpx2, "AsyncClient", _FakeHttp)
    monkeypatch.setattr(cli_mod, "streamable_http_client", _AsyncFakeStream)
    monkeypatch.setattr(cli_mod, "ClientSession", _FakeSession)

    async def _run_retry() -> str:
        mgr = _ResilientRemoteBridge("http://127.0.0.1:8765/mcp", "tok")
        return await mgr.run_serialized(lambda _s: asyncio.sleep(0, result="reconnected"))

    assert asyncio.run(_run_retry()) == "reconnected"
    assert calls == 2

    # Mutating operations (retry_op=False) must NOT retry if initialize() already succeeded!
    op_calls = 0

    class _HealthySession:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> _HealthySession:
            return self

        async def __aexit__(self, *args: Any) -> None:
            pass

        async def initialize(self) -> None:
            pass

    monkeypatch.setattr(cli_mod, "ClientSession", _HealthySession)

    async def _failing_mutation(_s: Any) -> str:
        nonlocal op_calls
        op_calls += 1
        raise RuntimeError("mid-response timeout")

    with pytest.raises(RuntimeError, match="mid-response timeout"):
        asyncio.run(
            _ResilientRemoteBridge("http://127.0.0.1:8765/mcp", "tok").run_serialized(
                _failing_mutation, retry_op=False
            )
        )
    assert op_calls == 1
    monkeypatch.undo()

    # Live subprocess stdio bridge against live Streamable HTTP Hub
    with _live_hub(tmp_path) as (base_url, cfg):
        tok = issue_access_token(
            cfg,
            user_id="alex",
            agent_id="claude-desktop",
            workspace_id="acme",
            scopes=["agent:read", "agent:write"],
        )
        env = {k: v for k, v in os.environ.items()}
        env["AGENTCONNECT_TOKEN"] = tok
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "agentconnect.cli.main", "bridge", "--url", f"{base_url}/mcp"],
            env=env,
        )

        async def run_bridge_client() -> tuple[list[str], list[str], list[str], bool, bool]:
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    init = await session.initialize()
                    rules = await session.read_resource("agentconnect://instructions")
                    assert init.instructions == rules.contents[0].text
                    tools = [t.name for t in (await session.list_tools()).tools]
                    prompts = [p.name for p in (await session.list_prompts()).prompts]
                    resources = [str(r.uri) for r in (await session.list_resources()).resources]
                    ok_call = await session.call_tool("check_goals", {"query": "smoke"})
                    err_call = await session.call_tool("compare_goal", {"goal_id": "GOAL-404"})
                    return (
                        tools,
                        prompts,
                        resources,
                        bool(ok_call.is_error),
                        bool(err_call.is_error),
                    )

        tools, prompts, resources, ok_err, missing_err = asyncio.run(run_bridge_client())
        assert "propose_decision" in tools
        assert "sync-after-call" in prompts
        assert "agentconnect://instructions" in resources
        assert ok_err is False
        assert missing_err is True


def test_cli_init_clients_opinions_confirm_decide_seed_and_remote_watch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CLI builds uvx/desktop configs (no human:confirm in agent JWT) and drives workflows."""
    runner = CliRunner()
    db_path = tmp_path / "cli.db"
    adr_dir = tmp_path / "adrs"
    adr_dir.mkdir()
    (adr_dir / "001-auth.md").write_text(
        "# Unified Token Service\nRotate HMAC keys via KMS.\n", encoding="utf-8"
    )

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTCONNECT_SQLITE_PATH", str(db_path))
    monkeypatch.setenv("AGENTCONNECT_WORKSPACE_ID", "acme")
    monkeypatch.setenv("AGENTCONNECT_AUTH_MODE", "token")
    monkeypatch.setenv("AGENTCONNECT_SECRET_KEY", "cli-test-secret-key-0123456789abcdef")

    # 1. init for all targets: claude --uvx, gemini, cursor, stdio-dev
    claude_out = tmp_path / "claude.json"
    res = runner.invoke(
        cli_app,
        [
            "init",
            "--user",
            "alex",
            "--client",
            "claude",
            "--uvx",
            "--workspace",
            "acme",
            "--out",
            str(claude_out),
            "--write-env",
        ],
    )
    assert res.exit_code == 0, res.output
    assert (tmp_path / ".env").exists()
    claude_cfg = json.loads(claude_out.read_text(encoding="utf-8"))["mcpServers"]["agentconnect"]
    assert claude_cfg["command"] == "uvx"
    assert "bridge" in claude_cfg["args"]
    agent_tok = claude_cfg["env"]["AGENTCONNECT_TOKEN"]
    verified = verify_access_token(
        agent_tok,
        Settings(workspace_id="acme", secret_key="cli-test-secret-key-0123456789abcdef"),
    )
    assert "human:confirm" not in verified.scopes

    gemini_out = tmp_path / "gemini.json"
    res_gem = runner.invoke(
        cli_app,
        [
            "init",
            "--user",
            "maya",
            "--client",
            "gemini",
            "--workspace",
            "acme",
            "--out",
            str(gemini_out),
        ],
    )
    assert res_gem.exit_code == 0
    assert (
        "headers"
        in json.loads(gemini_out.read_text(encoding="utf-8"))["mcpServers"]["agentconnect"]
    )

    stdio_out = tmp_path / "stdio.json"
    res_stdio = runner.invoke(
        cli_app,
        [
            "init",
            "--user",
            "sam",
            "--client",
            "stdio-dev",
            "--workspace",
            "acme",
            "--out",
            str(stdio_out),
        ],
    )
    assert res_stdio.exit_code == 0
    assert (
        "stdio"
        in json.loads(stdio_out.read_text(encoding="utf-8"))["mcpServers"]["agentconnect"]["args"]
    )

    # 2. token create, seed, opinions, confirm, decide, diff, watch --once locally
    tok_res = runner.invoke(
        cli_app,
        [
            "token",
            "create",
            "--user",
            "morgan",
            "--workspace",
            "acme",
            "--groups",
            "core",
            "--scopes",
            "agent:read,human:confirm",
        ],
    )
    assert tok_res.exit_code == 0
    assert tok_res.output.strip().count(".") == 2

    with _live_hub(tmp_path, allowed_adr_root=adr_dir) as (base_url, hub_cfg):
        monkeypatch.setenv("AGENTCONNECT_URL", base_url)
        monkeypatch.setenv(
            "AGENTCONNECT_TOKEN",
            issue_access_token(
                hub_cfg,
                user_id="morgan",
                agent_id="cli",
                scopes=["admin:*"],
            ),
        )
        seed_res = runner.invoke(
            cli_app,
            ["seed", "--adr-dir", str(adr_dir)],
        )
        assert seed_res.exit_code == 0
        m_goal = re.search(r"GOAL-[A-F0-9]+", seed_res.output)
        assert m_goal is not None
        goal_id = m_goal.group(0)

        assert runner.invoke(cli_app, ["diff", "GOAL-NOTFOUND"]).exit_code == 1
        assert runner.invoke(cli_app, ["confirm", "ART-NOTFOUND"]).exit_code == 1

        op_res = runner.invoke(
            cli_app,
            [
                "opinions",
                goal_id,
                "--opinion",
                "Prefer KMS envelope encryption",
                "--preferred",
                "KMS",
            ],
        )
        assert op_res.exit_code == 0

        dec_res = runner.invoke(
            cli_app,
            [
                "decide",
                goal_id,
                "--summary",
                "Adopt KMS envelope keys",
                "--rationale",
                "Zero downtime rotation",
                "--constraint",
                "Rotate every 30d",
                "--resolve-question",
                "KMS region?=us-east-1",
                "--expected-revision",
                "1",
                "--status",
                "CONVERGED",
            ],
        )
        assert dec_res.exit_code == 0

        diff_res = runner.invoke(cli_app, ["diff", goal_id])
        assert diff_res.exit_code == 0
        assert "Adopt KMS" in diff_res.output or "Unified Token Service" in diff_res.output

        watch_res = runner.invoke(cli_app, ["watch", "--once"])
        assert watch_res.exit_code == 0
        assert "GOAL_CREATED" in watch_res.output

        vtt_file = tmp_path / "sync.vtt"
        vtt_file.write_text(
            "WEBVTT\n\n00:00:01.000 --> 00:00:05.000\n<v Alex>Agreed on Redis Cluster.</v>\n",
            encoding="utf-8",
        )
        runner = CliRunner()
        cli_res = runner.invoke(
            cli_app,
            [
                "ingest-call",
                str(vtt_file),
                "--title",
                "CLI Sync Call",
            ],
        )
        assert cli_res.exit_code == 0, cli_res.output
        assert "PENDING_HUMAN" in cli_res.output
        staged_goal = re.search(r"GOAL-[A-F0-9]+", cli_res.output)
        draft = re.search(r"DEC-[A-F0-9]+", cli_res.output)
        assert staged_goal and draft
        confirmed = runner.invoke(cli_app, ["confirm-decision", draft.group()])
        assert confirmed.exit_code == 0 and "HUMAN_CONFIRMED" in confirmed.output
        diff = runner.invoke(cli_app, ["diff", staged_goal.group()])
        assert diff.exit_code == 0 and "ACTIVE" in diff.output

    with _live_hub(tmp_path / "remote") as (base_url, hub_cfg):
        alice_tok = issue_access_token(
            hub_cfg,
            user_id="alice",
            agent_id="claude",
            workspace_id="acme",
            scopes=["agent:read", "agent:write"],
        )
        human_tok = issue_access_token(
            hub_cfg,
            user_id="morgan",
            agent_id="cli",
            workspace_id="acme",
            scopes=["agent:read", "agent:write", "human:confirm"],
        )

        async def publish_remote(session: ClientSession) -> tuple[str, str]:
            pf = json.loads(
                (await session.call_tool("check_goals", {"query": "remote"})).content[0].text
            )  # type: ignore[union-attr]
            pub = json.loads(
                (
                    await session.call_tool(
                        "publish_context",
                        {
                            "preflight_token": pf["preflight_token"],
                            "artifact_type": "PROPOSAL",
                            "title": "Remote CLI Goal",
                            "context": "Remote CLI verification.",
                            "domain_tags": ["cli"],
                        },
                    )
                )
                .content[0]
                .text  # type: ignore[union-attr]
            )
            draft = json.loads(
                (
                    await session.call_tool(
                        "propose_decision",
                        {
                            "goal_id": pub["goal"]["goal_id"],
                            "decision_summary": "Remote drafted decision",
                            "rationale": "Drafted over HTTP",
                        },
                    )
                )
                .content[0]
                .text  # type: ignore[union-attr]
            )
            return pub["goal"]["goal_id"], draft["decision"]["decision_id"]

        r_goal_id, r_dec_id = asyncio.run(_mcp_call(f"{base_url}/mcp", alice_tok, publish_remote))

        assert (
            runner.invoke(
                cli_app,
                [
                    "opinions",
                    r_goal_id,
                    "--opinion",
                    "Looks good remotely",
                    "--url",
                    base_url,
                    "--token",
                    human_tok,
                ],
            ).exit_code
            == 0
        )
        assert (
            runner.invoke(
                cli_app,
                [
                    "confirm-decision",
                    r_dec_id,
                    "--approve",
                    "--url",
                    base_url,
                    "--token",
                    human_tok,
                ],
            ).exit_code
            == 0
        )
        rem_diff = runner.invoke(
            cli_app, ["diff", r_goal_id, "--url", base_url, "--token", human_tok]
        )
        assert rem_diff.exit_code == 0
        assert "Remote CLI Goal" in rem_diff.output
        rem_watch = runner.invoke(
            cli_app, ["watch", "--once", "--url", base_url, "--token", alice_tok]
        )
        assert rem_watch.exit_code == 0
        assert "DECISION_RECORDED" in rem_watch.output
