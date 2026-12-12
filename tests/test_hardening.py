"""Unit tests for PostgresStore SQL/locking, config safety, and dashboard CSP hardening."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agentconnect.config import Settings
from agentconnect.core.vocab import expand_query_terms, normalize_tags
from agentconnect.models import (
    ArtifactType,
    CritiqueKind,
    GoalStatus,
    StructuredArtifactBody,
)


def test_vocab_config_hardening_dashboard_csp_and_client_templates() -> None:
    """Verify vocab normalization, config safety guards, CSP dashboard JS, and client configs."""
    # Hyphenated / short vocab tokens preserved
    assert normalize_tags(["ad-server", "PostgreSQL", "Rate-Limiting"]) == [
        "ad-serving",
        "postgresql",
        "rate-limiting",
    ]
    expanded = expand_query_terms("pg failover")
    assert expanded is not None and "postgresql" in expanded

    # Secret & loopback validation in config.py
    with pytest.raises(ValueError, match="AGENTCONNECT_SECRET_KEY"):
        Settings(auth_mode="token", secret_key="short").ensure_persistent_secret()
    with pytest.raises(ValueError, match="placeholder"):
        Settings(
            auth_mode="token",
            secret_key="change-me-in-production-agentconnect-secret",
        )
    with pytest.raises(RuntimeError, match="loopback"):
        Settings(auth_mode="dev", host="0.0.0.0").ensure_safe_network_bind()

    Settings(
        auth_mode="token",
        host="0.0.0.0",
        secret_key="prod-grade-hmac-secret-0123456789abcdef",
    ).ensure_persistent_secret()

    # Dashboard strict CSP (no inline <script> and no on* event handlers) + extracted dashboard.js
    repo_root = Path(__file__).resolve().parents[1]
    html = (repo_root / "src" / "agentconnect" / "server" / "dashboard.html").read_text(
        encoding="utf-8"
    )
    assert re.search(r"\bon(?:click|change|submit|input)\s*=", html, re.IGNORECASE) is None
    assert "<script>" not in html
    assert '<script src="/dashboard.js"></script>' in html

    # Confirm decision parity: converges goal, acknowledges disputed critiques, blocks CLOSED goals
    import tempfile

    from agentconnect.core.service import AgentConnectService
    from agentconnect.models import CallerPrincipal
    from agentconnect.storage.sqlite_store import SQLiteStore

    with tempfile.TemporaryDirectory() as td:
        st = SQLiteStore(Path(td) / "p2.db")
        try:
            svc = AgentConnectService(
                st, Settings(workspace_id="acme", secret_key="p2-parity-secret-key-0123456789ab")
            )
            alice = CallerPrincipal(
                user_id="alice",
                agent_id="claude",
                workspace_id="acme",
                scopes=["agent:read", "agent:write"],
            )
            bob = CallerPrincipal(
                user_id="bob",
                agent_id="codex",
                workspace_id="acme",
                scopes=["agent:read", "agent:write"],
            )
            human = CallerPrincipal(
                user_id="alice",
                agent_id="human",
                workspace_id="acme",
                scopes=["agent:read", "agent:write", "human:confirm"],
            )
            pf = svc.check_goals(alice, query="parity")
            pub = svc.publish_context(
                alice,
                preflight_token=pf.preflight_token,
                artifact_type=ArtifactType.PROPOSAL,
                title="Parity Convergence Check",
                domain_tags=["ops"],
                structured_body=StructuredArtifactBody(context="Needs decision parity."),
            )
            # Trigger disputed critique (exceed max_critique_rounds=2 -> round 3)
            for rnd in range(3):
                svc.post_critique(
                    bob,
                    goal_id=pub.goal.goal_id,
                    artifact_id=pub.artifact.artifact_id,
                    kind=CritiqueKind.CRITIQUE,
                    evidence_ref=f"file.py#L{rnd + 1}",
                    summary=f"Disputed point {rnd + 1}",
                )
            draft = svc.propose_decision(
                alice,
                goal_id=pub.goal.goal_id,
                decision_summary="Converge parity",
                rationale="Resolved cleanly.",
            )
            svc.confirm_decision(
                human,
                decision_id=draft.decision_id,
                approve=True,
                new_goal_status=GoalStatus.CONVERGED,
            )
            diff_after = svc.compare_goal(alice, pub.goal.goal_id)
            assert diff_after.goal_status == GoalStatus.CONVERGED
            assert diff_after.disputed_critiques == []

            # Requesters CAN see their own pending grants via list_visible_grants
            svc.request_clarification(
                bob,
                goal_id=pub.goal.goal_id,
                artifact_id=pub.artifact.artifact_id,
                question="Timing budget?",
                reason="Verify latency SLO",
            )
            bob_grants = svc.list_visible_grants(bob, goal_id=pub.goal.goal_id)
            assert len(bob_grants) == 1
            assert bob_grants[0].requester_user == "bob"

            # Closed goal rejects confirm_decision(..., approve=True, new_goal_status=None)
            closed_draft = svc.propose_decision(
                alice,
                goal_id=pub.goal.goal_id,
                decision_summary="Close check",
                rationale="Closure test.",
            )
            svc.record_human_decision(
                human,
                goal_id=pub.goal.goal_id,
                decision_summary="Close goal now",
                rationale="Superseded",
                new_goal_status=GoalStatus.CLOSED,
            )
            with pytest.raises(ValueError, match="CLOSED"):
                svc.confirm_decision(human, decision_id=closed_draft.decision_id, approve=True)
        finally:
            st.close()

    # Shipped client configs parse cleanly and never leak admin/human scopes
    for rel in (
        "integrations/clients/claude_code.json",
        "integrations/clients/local_stdio_dev.json",
    ):
        parsed = json.loads((repo_root / rel).read_text(encoding="utf-8"))
        assert "mcpServers" in parsed
        raw_text = json.dumps(parsed)
        assert "human:confirm" not in raw_text
        assert "admin:*" not in raw_text


def test_each_log_record_is_one_json_line():
    import io
    import logging

    from agentconnect.server.mcp_app import _JsonFormatter

    out = io.StringIO()
    handler = logging.StreamHandler(out)
    handler.setFormatter(_JsonFormatter())
    logger = logging.Logger("test")
    logger.addHandler(handler)
    logger.info('hello "world"')
    try:
        raise ValueError("first\nsecond")
    except ValueError:
        logger.exception("failed")
    plain, error = map(json.loads, out.getvalue().splitlines())
    assert plain["msg"] == 'hello "world"'
    assert "ValueError" in error["traceback"]
