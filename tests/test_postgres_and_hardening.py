"""Unit tests for PostgresStore SQL/locking, config safety, and dashboard CSP hardening."""

from __future__ import annotations

import json
import os
import re
import sys
import types
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from agentconnect.config import Settings
from agentconnect.core.vocab import expand_query_terms, normalize_tags
from agentconnect.models import (
    Artifact,
    ArtifactType,
    CritiqueKind,
    CritiqueStatus,
    DecisionStatus,
    GoalStatus,
    GrantStatus,
    OutboxStatus,
    StructuredArtifactBody,
    VisibilityScope,
    utc_now,
)
from agentconnect.storage.base import RevisionConflictError
from agentconnect.storage.postgres_store import PostgresStore


class _FakeCursor:
    def __init__(self, rows: list[dict[str, Any]] | None = None, rowcount: int = 1) -> None:
        self._rows = rows or []
        self.rowcount = rowcount

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _FakeConn:
    def __init__(self, responder: Any) -> None:
        self.queries: list[tuple[str, Any]] = []
        self.committed = 0
        self._responder = responder

    def execute(self, sql: str, params: Any = None) -> _FakeCursor:
        self.queries.append((" ".join(sql.split()), params))
        return self._responder(sql, params)

    def commit(self) -> None:
        self.committed += 1


class _FakePool:
    def __init__(
        self,
        dsn: str,
        *,
        min_size: int,
        max_size: int,
        open: bool,
        configure: Any,
        kwargs: dict[str, Any],
        responder: Any,
    ) -> None:
        self.dsn = dsn
        self.min_size = min_size
        self.max_size = max_size
        self.open = open
        self.configure = configure
        self.kwargs = kwargs
        self.conn = _FakeConn(responder)
        self.closed = False
        if configure is not None:
            configure(self.conn)

    @contextmanager
    def connection(self) -> Any:
        yield self.conn

    def close(self) -> None:
        self.closed = True


def _install_fake_psycopg(monkeypatch: pytest.MonkeyPatch, responder: Any) -> dict[str, Any]:
    state: dict[str, Any] = {}
    fake_psycopg = types.ModuleType("psycopg")
    fake_rows = types.ModuleType("psycopg.rows")
    sentinel_dict_row = object()
    fake_rows.dict_row = sentinel_dict_row  # type: ignore[attr-defined]
    fake_psycopg.rows = fake_rows  # type: ignore[attr-defined]

    fake_pool_mod = types.ModuleType("psycopg_pool")

    def pool_factory(dsn: str, **kwargs: Any) -> _FakePool:
        pool = _FakePool(
            dsn,
            min_size=kwargs["min_size"],
            max_size=kwargs["max_size"],
            open=kwargs["open"],
            configure=kwargs["configure"],
            kwargs=kwargs["kwargs"],
            responder=responder,
        )
        state["pool"] = pool
        return pool

    fake_pool_mod.ConnectionPool = pool_factory  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "psycopg", fake_psycopg)
    monkeypatch.setitem(sys.modules, "psycopg.rows", fake_rows)
    monkeypatch.setitem(sys.modules, "psycopg_pool", fake_pool_mod)
    state["dict_row"] = sentinel_dict_row
    return state


def test_postgres_store_missing_extra_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """PostgresStore fails with explicit pip install instruction when psycopg_pool is absent."""
    monkeypatch.setitem(sys.modules, "psycopg_pool", None)
    with pytest.raises(RuntimeError, match="agentconnect\\[postgres\\]"):
        PostgresStore("postgresql://user:pass@localhost/db")


def test_postgres_store_pool_ddl_sql_parity_and_row_locks(monkeypatch: pytest.MonkeyPatch) -> None:
    """PostgresStore issues GIN indexes, UTC setup, visibility SQL filters, and FOR UPDATE locks."""
    now = utc_now()
    sample_goal_row: dict[str, Any] = {
        "goal_id": "GOAL-PG1",
        "workspace_id": "acme",
        "origin_node": "hub-1",
        "title": "PostgreSQL Migration Plan",
        "summary": "Verify ConnectionPool and row locks.",
        "owner_user": "alice",
        "owner_agent": "claude",
        "domain_tags": ["pg", "checkout"],
        "visibility": VisibilityScope.PROJECT_ACL.value,
        "acl_principals": ["group:payments"],
        "status": GoalStatus.ACTIVE.value,
        "revision": 2,
        "ttl_expires_at": now + timedelta(days=7),
        "external_ref": None,
        "created_at": now,
        "updated_at": now,
    }
    sample_crit_row: dict[str, Any] = {
        "critique_id": "CRT-PG1",
        "goal_id": "GOAL-PG1",
        "artifact_id": "ART-PG1",
        "workspace_id": "acme",
        "author_user": "bob",
        "author_agent": "codex",
        "kind": CritiqueKind.CRITIQUE.value,
        "round_number": 1,
        "status": CritiqueStatus.OPEN.value,
        "evidence_ref": "src/db.py#L10",
        "summary": "Need index on (workspace_id, status).",
        "proposed_alternative": None,
        "acknowledged_by": None,
        "acknowledged_at": None,
        "created_at": now,
    }
    sample_grant_row: dict[str, Any] = {
        "grant_id": "GRT-PG1",
        "goal_id": "GOAL-PG1",
        "artifact_id": "ART-PG1",
        "workspace_id": "acme",
        "requester_user": "bob",
        "requester_agent": "codex",
        "granter_user": "alice",
        "question": "Hash key scheme?",
        "reason": "Shard cache keys",
        "scope": "meta_extract",
        "status": GrantStatus.APPROVED.value,
        "response_extract": "Prefix with tenant_id",
        "expires_at": now + timedelta(minutes=20),
        "created_at": now,
        "resolved_at": now,
    }
    sample_dec_row: dict[str, Any] = {
        "decision_id": "DEC-PG1",
        "goal_id": "GOAL-PG1",
        "workspace_id": "acme",
        "decided_by": "alice",
        "proposed_by_agent": "claude",
        "status": DecisionStatus.PENDING_HUMAN.value,
        "decision_summary": "Use advisory lock on DDL.",
        "rationale": "Prevents race across replicas.",
        "accepted_constraints": ["UTC timestamps"],
        "rejected_options": [],
        "resolved_questions": {},
        "goal_revision": 2,
        "created_at": now,
        "confirmed_at": None,
    }
    sample_ev_row: dict[str, Any] = {
        "event_id": "EVT-PG1",
        "workspace_id": "acme",
        "event_type": "ARTIFACT_PUBLISHED",
        "goal_id": "GOAL-PG1",
        "actor_user": "alice",
        "target_users": ["bob"],
        "payload": {"title": "PG Plan"},
        "delivered": False,
        "webhook_status": OutboxStatus.PENDING.value,
        "delivery_attempts": 0,
        "next_attempt_at": None,
        "claimed_by": None,
        "claimed_until": None,
        "last_error": None,
        "created_at": now,
    }

    def responder(sql: str, params: Any) -> _FakeCursor:
        norm = " ".join(sql.split()).upper()
        if norm.startswith("SELECT 1"):
            return _FakeCursor([{"?column?": 1}])
        if "COUNT(*)" in norm and "FROM OUTBOX_EVENTS" in norm:
            return _FakeCursor([{"webhook_status": "PENDING", "cnt": 2}])
        if "FROM GOALS" in norm and norm.startswith("SELECT"):
            return _FakeCursor([sample_goal_row])
        if "FROM CRITIQUES" in norm and norm.startswith("SELECT"):
            return _FakeCursor([sample_crit_row])
        if "FROM CLARIFICATION_GRANTS" in norm and norm.startswith("SELECT"):
            return _FakeCursor([sample_grant_row])
        if "FROM HUMAN_DECISIONS" in norm and norm.startswith("SELECT"):
            return _FakeCursor([sample_dec_row])
        if "FROM OUTBOX_EVENTS" in norm and norm.startswith("SELECT"):
            return _FakeCursor([sample_ev_row])
        if "RETURNING *" in norm:
            return _FakeCursor([sample_ev_row])
        return _FakeCursor(rowcount=1)

    state = _install_fake_psycopg(monkeypatch, responder)
    store = PostgresStore("postgresql://u:p@localhost:5432/agentconnect", min_size=2, max_size=8)
    pool: _FakePool = state["pool"]
    conn: _FakeConn = pool.conn

    assert pool.min_size == 2 and pool.max_size == 8
    assert pool.kwargs["row_factory"] is state["dict_row"]
    assert any("SET TIME ZONE 'UTC'" in q for q, _ in conn.queries)

    store.ping()
    store.init_schema()
    ddl = "\n".join(q for q, _ in conn.queries)
    assert "pg_advisory_xact_lock" in ddl
    assert "idx_goals_domain_tags" in ddl
    assert "idx_goals_acl_principals" in ddl
    assert "schema_migrations" in ddl
    assert "domain_tags::text" in ddl
    assert "ON DELETE CASCADE" in ddl

    # search_goals with empty tags=[] vs non-empty tags + SQL visibility clause
    conn.queries.clear()
    res_no_tags = store.search_goals(
        "acme",
        query="postgres",
        tags=[],
        include_stale=True,
        limit=10,
        viewer_user="bob",
        viewer_groups=["payments"],
    )
    assert len(res_no_tags) == 1
    q_no_tags, _ = conn.queries[-1]
    assert "acl_principals ?|" in q_no_tags
    assert "domain_tags ?|" not in q_no_tags

    conn.queries.clear()
    store.search_goals(
        "acme",
        query=None,
        tags=["pg"],
        include_stale=False,
        limit=5,
        viewer_user="bob",
        viewer_groups=["payments"],
    )
    q_with_tags, _ = conn.queries[-1]
    assert "domain_tags ?|" in q_with_tags

    # Optimistic lock conflict on revision=1 against row revision=2 includes current_snapshot
    art = Artifact(
        artifact_id="ART-PG2",
        goal_id="GOAL-PG1",
        workspace_id="acme",
        origin_node="hub-1",
        type=ArtifactType.PROPOSAL,
        author_user="alice",
        author_agent="claude",
        structured_body=StructuredArtifactBody(context="Concurrent edit."),
        content_digest="abc123",
        created_at=now,
        updated_at=now,
    )
    with pytest.raises(RevisionConflictError) as exc_info:
        store.update_goal_and_add_artifact(
            "acme",
            "GOAL-PG1",
            expected_revision=1,
            summary=None,
            domain_tags=None,
            ttl_expires_at=now + timedelta(days=3),
            artifact=art,
        )
    assert exc_info.value.current_revision == 2
    assert exc_info.value.resource_id == "GOAL-PG1"
    assert exc_info.value.current_snapshot["title"] == "PostgreSQL Migration Plan"

    # consume_grant locks FOR UPDATE and clears response_extract=NULL
    conn.queries.clear()
    consumed = store.consume_grant("acme", "GRT-PG1", now)
    assert consumed is not None
    assert consumed.status == GrantStatus.CONSUMED
    assert consumed.response_extract == "Prefix with tenant_id"
    assert any("FOR UPDATE" in q for q, _ in conn.queries)
    assert any("response_extract = NULL" in q for q, _ in conn.queries)

    # claim_pending_events uses FOR UPDATE SKIP LOCKED
    conn.queries.clear()
    claimed = store.claim_pending_events("acme", "worker-1", now, lease_seconds=30, limit=10)
    assert len(claimed) == 1
    assert any("FOR UPDATE SKIP LOCKED" in q for q, _ in conn.queries)

    # New helper getters, ACL update, outbox stats, & nonce/retention parity
    assert store.get_critique("acme", "CRT-PG1") is not None
    assert store.get_decision("acme", "DEC-PG1") is not None
    assert store.register_replay_nonce("slack", "n1", now + timedelta(minutes=5), now) is True
    assert store.get_outbox_stats("acme")["PENDING"] == 2
    conn.queries.clear()
    updated_acl = store.update_goal_acl("acme", "GOAL-PG1", VisibilityScope.TEAM_PUBLIC, [], now)
    assert updated_acl.goal_id == "GOAL-PG1"
    assert any(
        "UPDATE GOALS SET VISIBILITY" in q.upper() and "AND REVISION = %S" in q.upper()
        for q, _ in conn.queries
    )
    assert store.purge_retention(now) == 5

    store.close()
    assert pool.closed is True


@pytest.mark.skipif(
    not os.getenv("AGENTCONNECT_TEST_POSTGRES_DSN"),
    reason="Set AGENTCONNECT_TEST_POSTGRES_DSN to run live PostgreSQL parity tests",
)
def test_postgres_live_dsn_parity() -> None:
    """Real Postgres integration suite running CRUD, FTS, OCC, locks, grants, and OAuth parity."""
    import time

    from agentconnect.core.service import AgentConnectService
    from agentconnect.models import (
        CallerPrincipal,
        DecisionStatus,
        HumanDecision,
        VerificationState,
    )

    dsn = os.environ["AGENTCONNECT_TEST_POSTGRES_DSN"]
    cfg = Settings(
        storage_backend="postgres",
        postgres_dsn=dsn,
        workspace_id=f"pg-ci-{int(time.time())}",
        secret_key="pg-live-ci-secret-key-at-least-32-bytes!",
    )
    store = PostgresStore(dsn)
    try:
        store.init_schema()
        store.ping()
        svc = AgentConnectService(store, cfg)
        alice = CallerPrincipal(
            user_id="alice",
            agent_id="claude-web",
            workspace_id=cfg.workspace_id,
            scopes=["agent:read", "agent:write", "human:confirm"],
        )
        bob = CallerPrincipal(
            user_id="bob",
            agent_id="gemini-web",
            workspace_id=cfg.workspace_id,
            scopes=["agent:read", "agent:write", "human:confirm"],
        )
        pub = svc.publish_context(
            alice,
            preflight_token=svc.check_goals(alice).preflight_token,
            artifact_type=ArtifactType.PROPOSAL,
            title="Live Postgres Pool Check",
            domain_tags=["postgresql", "caching"],
            structured_body=StructuredArtifactBody(context="Real Postgres FTS and OCC"),
        )
        assert svc.check_goals(bob, query="caching").goals
        with pytest.raises(RevisionConflictError):
            svc.publish_context(
                bob,
                preflight_token=svc.check_goals(bob).preflight_token,
                goal_id=pub.goal.goal_id,
                expected_revision=99,
                artifact_type=ArtifactType.PROPOSAL,
                structured_body=StructuredArtifactBody(context="Stale"),
            )
        updated_acl = svc.update_goal_acl(
            alice,
            goal_id=pub.goal.goal_id,
            visibility=VisibilityScope.PROJECT_ACL,
            acl_principals=["user:alice"],
        )
        assert updated_acl.visibility == VisibilityScope.PROJECT_ACL
        confirmed = svc.confirm_artifact(
            alice,
            artifact_id=pub.artifact.artifact_id,
            target_state=VerificationState.HUMAN_CONFIRMED,
        )
        assert confirmed.verification_state == VerificationState.HUMAN_CONFIRMED
        dec = svc.propose_decision(
            bob,
            goal_id=pub.goal.goal_id,
            decision_summary="Use PgBouncer",
            rationale="Pool connections cleanly",
        )
        assert dec.status == DecisionStatus.PENDING_HUMAN
        dec_ok = svc.confirm_decision(
            alice, decision_id=dec.decision_id, approve=True, new_goal_status=GoalStatus.CONVERGED
        )
        assert isinstance(dec_ok, HumanDecision)
        assert dec_ok.status == DecisionStatus.HUMAN_CONFIRMED
        assert "PENDING" in store.get_outbox_stats(cfg.workspace_id)
    finally:
        store.close()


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
    js = (repo_root / "src" / "agentconnect" / "server" / "dashboard.js").read_text(
        encoding="utf-8"
    )
    assert re.search(r"\bon(?:click|change|submit|input)\s*=", html, re.IGNORECASE) is None
    assert "<script>" not in html
    assert '<script src="/dashboard.js"></script>' in html
    assert 'id="goalSearchInput"' in html
    assert 'id="statusFilter"' in html
    assert 'id="autoRefreshBtn"' in html
    assert 'id="toggleConnectorsBtn"' in html
    assert 'id="connectorsPanel"' in html
    assert 'id="ssoLoginLink"' in html
    assert 'id="sessionBadge"' in html
    assert 'id="logoutBtn"' in html
    for required_action in (
        "confirm-artifact",
        "confirm-decision",
        'data-approve="false"',
        "ack-critique",
        "resolve-grant",
        "reopen-goal",
        "update-acl",
        "revoke-oauth-client",
        "revoke-oauth-session",
        "ingest-transcript",
    ):
        assert required_action in js
    assert "Accepted Constraints" in js
    assert "Rejected Options" in js
    assert "Assumptions" in js
    assert "Evidence" in js
    assert "X-AgentConnect-CSRF" in js
    assert "function esc(" in js
    assert "addEventListener('click'" in js
    assert "goalSearchInput" in js
    assert "statusFilter" in js
    assert "'?q='" in js
    assert "Paste your Human Dashboard Token" in js
    assert "if (selectedGoalId)" in js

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
