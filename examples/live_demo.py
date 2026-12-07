"""Live end-to-end demo against a running AgentConnect HTTP + MCP hub.

Usage:
    # Terminal 1: start hub (dev mode allows immediate browser dashboard preview while
    # still validating Bearer JWTs sent by agents):
    AGENTCONNECT_AUTH_MODE=dev AGENTCONNECT_SECRET_KEY=demo-secret-key-at-least-32-bytes! \\
      uv run agentconnect serve --transport http --host 127.0.0.1 --port 8765

    # Terminal 2: run the multi-agent demo against the live server:
    AGENTCONNECT_SECRET_KEY=demo-secret-key-at-least-32-bytes! \\
      uv run python examples/live_demo.py --url http://127.0.0.1:8765
"""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import Any

import httpx
import httpx2
import mcp.types as types
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from agentconnect.config import Settings
from agentconnect.security.auth import issue_access_token


def _parse_tool_json(result: types.CallToolResult) -> dict[str, Any]:
    block = result.content[0]
    if not isinstance(block, types.TextContent):
        raise TypeError(f"Expected TextContent from MCP tool, got {type(block)!r}")
    data: dict[str, Any] = json.loads(block.text)
    return data


def _parse_framed_json(result: types.CallToolResult) -> dict[str, Any]:
    block = result.content[0]
    if not isinstance(block, types.TextContent):
        raise TypeError(f"Expected TextContent from MCP tool, got {type(block)!r}")
    text = block.text
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError(f"No JSON object found inside framed text: {text[:120]}")
    data: dict[str, Any] = json.loads(text[start : end + 1])
    return data


async def run_demo(base_url: str, settings: Settings) -> None:
    """Drive two isolated Human+Agent sessions + a Human Decision against a live hub."""
    base = base_url.rstrip("/")
    mcp_url = f"{base}/mcp"

    health = httpx.get(f"{base}/healthz", timeout=5.0)
    health.raise_for_status()
    print(f"[1/6] Hub healthy: {health.json()}")

    tok_atharva = issue_access_token(
        settings,
        user_id="atharva",
        agent_id="agent-atharva-01",
        scopes=["agent:read", "agent:write", "human:confirm"],
    )
    tok_pruthviraj = issue_access_token(
        settings,
        user_id="pruthviraj",
        agent_id="agent-pruthviraj-01",
        scopes=["agent:read", "agent:write"],
    )

    # Session A: Atharva's agent checks goals and publishes an initial Redis eviction proposal.
    async with httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {tok_atharva}"}, timeout=15.0
    ) as client_a:
        async with streamable_http_client(mcp_url, http_client=client_a) as (ra, wa):
            async with ClientSession(ra, wa) as sess_a:
                await sess_a.initialize()
                chk_a = await sess_a.call_tool("check_goals", {"query": "redis eviction"})
                pf_a = _parse_tool_json(chk_a)["preflight_token"]

                pub_a = await sess_a.call_tool(
                    "publish_context",
                    {
                        "preflight_token": pf_a,
                        "artifact_type": "PROPOSAL",
                        "title": "Optimize Redis eviction policy for ad-serving cache",
                        "summary": "Evaluating allkeys-lru vs volatile-lfu under 64GB shard cap",
                        "domain_tags": ["redis", "caching", "ad-serving", "latency"],
                        "context": "Current memory ceiling is 64GB per shard at peak QPS.",
                        "constraints": [
                            "Zero downtime migration",
                            "p99 latency must stay < 12ms",
                        ],
                        "proposed_option": (
                            "Switch cluster eviction policy to volatile-lfu (15m TTL)"
                        ),
                        "open_questions": [
                            "Does billing service rely on persistent keys in this cluster?"
                        ],
                        "human_opinion": (
                            "Prefer keeping a single Redis cluster if operational complexity "
                            "remains low."
                        ),
                        "evidence_refs": ["infra/redis/ad_cache.tf:34"],
                    },
                )
                pub_a_data = _parse_tool_json(pub_a)
                goal_id = pub_a_data["goal"]["goal_id"]
                art_a_id = pub_a_data["artifact"]["artifact_id"]
                rev_after_a = pub_a_data["goal"]["revision"]
                print(
                    f"[2/6] Atharva published {goal_id} / {art_a_id} "
                    f"(state={pub_a_data['artifact']['verification_state']}, rev={rev_after_a})"
                )

    # Session B: Pruthviraj's agent discovers the goal, adds billing constraints + critique.
    async with httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {tok_pruthviraj}"}, timeout=15.0
    ) as client_b:
        async with streamable_http_client(mcp_url, http_client=client_b) as (rb, wb):
            async with ClientSession(rb, wb) as sess_b:
                await sess_b.initialize()
                chk_b = await sess_b.call_tool("check_goals", {"query": "redis"})
                pf_b = _parse_tool_json(chk_b)["preflight_token"]

                pub_b = await sess_b.call_tool(
                    "publish_context",
                    {
                        "preflight_token": pf_b,
                        "goal_id": goal_id,
                        "expected_revision": rev_after_a,
                        "artifact_type": "PROPOSAL",
                        "domain_tags": ["billing"],
                        "context": (
                            "Billing service shares this Redis cluster for distributed locks."
                        ),
                        "constraints": [
                            "Zero downtime migration",
                            "Billing keys must never be evicted by TTL or LFU",
                        ],
                        "proposed_option": (
                            "Key-prefix isolation (billing:* persistent, ads:* volatile-lfu)"
                        ),
                        "open_questions": [
                            "Can ad-serving tolerate +1.5ms overhead from prefix namespacing?"
                        ],
                        "human_opinion": (
                            "Cannot risk losing billing locks; willing to trade ~1.5ms p99 "
                            "for safety."
                        ),
                        "evidence_refs": ["services/billing/lock_store.py:71"],
                    },
                )
                pub_b_data = _parse_tool_json(pub_b)
                print(
                    f"[3/6] Pruthviraj updated {goal_id} -> "
                    f"{pub_b_data['artifact']['artifact_id']} "
                    f"(rev={pub_b_data['goal']['revision']})"
                )

                crit = await sess_b.call_tool(
                    "post_critique",
                    {
                        "goal_id": goal_id,
                        "artifact_id": art_a_id,
                        "kind": "CRITIQUE",
                        "evidence_ref": "services/billing/lock_store.py:71",
                        "summary": "Global volatile-lfu puts billing lock keys at eviction risk.",
                        "proposed_alternative": "Prefix isolation or split Redis cluster.",
                    },
                )
                crit_data = _parse_tool_json(crit)
                print(f"[4/6] Posted bounded critique {crit_data['critique']['critique_id']}")

                diff_res = await sess_b.call_tool("compare_goal", {"goal_id": goal_id})
                diff_data = _parse_framed_json(diff_res)
                print(
                    f"[5/6] ConflictDiff ready: "
                    f"{len(diff_data['potential_conflicts'])} conflict(s), "
                    f"{len(diff_data['open_questions'])} open question(s)"
                )

    # Also seed a second goal that already went through Step 4+5 (Human Decision synced).
    async with httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {tok_atharva}"}, timeout=15.0
    ) as client_a2:
        async with streamable_http_client(mcp_url, http_client=client_a2) as (ra2, wa2):
            async with ClientSession(ra2, wa2) as sess_a2:
                await sess_a2.initialize()
                chk2 = await sess_a2.call_tool("check_goals", {"query": "oauth"})
                pf2 = _parse_tool_json(chk2)["preflight_token"]
                pub2 = await sess_a2.call_tool(
                    "publish_context",
                    {
                        "preflight_token": pf2,
                        "artifact_type": "PROPOSAL",
                        "title": "OAuth 2.1 audience validation for MCP Gateway",
                        "domain_tags": ["security", "oauth", "mcp"],
                        "context": (
                            "Prevent confused-deputy token forwarding across internal tools."
                        ),
                        "constraints": ["Validate iss and aud on every request"],
                        "proposed_option": "Strict HS256/OIDC aud validation per MCP service",
                        "human_opinion": "Enforce strict audience rejection with zero fallback.",
                    },
                )
                pub2_data = _parse_tool_json(pub2)
                goal2_id = pub2_data["goal"]["goal_id"]
                art2_id = pub2_data["artifact"]["artifact_id"]

    httpx.post(
        f"{base}/api/v1/artifacts/{art2_id}/confirm",
        headers={"Authorization": f"Bearer {tok_atharva}"},
        json={"target_state": "HUMAN_CONFIRMED"},
        timeout=5.0,
    ).raise_for_status()
    httpx.post(
        f"{base}/api/v1/goals/{goal2_id}/decisions",
        headers={"Authorization": f"Bearer {tok_atharva}"},
        json={
            "decision_summary": "Mandate strict aud/iss validation on all MCP endpoints",
            "rationale": "Zero confused-deputy exposure outweighs client migration effort.",
            "accepted_constraints": ["Every MCP bearer token must match server aud"],
            "new_goal_status": "CONVERGED",
        },
        timeout=5.0,
    ).raise_for_status()

    print(f"[6/6] Seeded converged goal {goal2_id} with HUMAN_CONFIRMED decision.")
    print(f"\nDashboard URL : {base}/")
    print(f"MCP Endpoint  : {mcp_url}")
    print(f"Atharva JWT   : {tok_atharva}")
    print(f"Pruthviraj JWT: {tok_pruthviraj}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run AgentConnect live multi-agent demo.")
    parser.add_argument("--url", default="http://127.0.0.1:8765", help="Running hub base URL")
    args = parser.parse_args()
    asyncio.run(run_demo(args.url, Settings()))


if __name__ == "__main__":
    main()
