"""Tests for concurrency races, OCC, TTL decay, idempotency, lifecycle, and SQL visibility."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.models import (
    ArtifactType,
    CallerPrincipal,
    CritiqueKind,
    GoalStatus,
    GrantStatus,
    StructuredArtifactBody,
    VerificationState,
    VisibilityScope,
    utc_now,
)
from agentconnect.security.auth import PreflightTokenError
from agentconnect.storage.base import (
    AuthorizationError,
    IdempotencyConflictError,
    RevisionConflictError,
)
from agentconnect.storage.sqlite_store import SQLiteStore


def _make_service(tmp_path, **overrides) -> AgentConnectService:
    cfg = Settings(
        sqlite_path=tmp_path / "state.db",
        secret_key="state-test-secret-key-32-bytes!!",
        **overrides,
    )
    return AgentConnectService(SQLiteStore(cfg.sqlite_path), cfg)


def test_preflight_token_required_and_user_bound(tmp_path) -> None:
    svc = _make_service(tmp_path, require_preflight_token=True)
    alex = CallerPrincipal(user_id="alex", agent_id="a1")
    jordan = CallerPrincipal(user_id="jordan", agent_id="j1")

    with pytest.raises(PreflightTokenError):
        svc.publish_context(
            alex,
            preflight_token=None,
            artifact_type=ArtifactType.PROBLEM_SPEC,
            title="Bypass preflight",
            domain_tags=["redis"],
            structured_body=StructuredArtifactBody(context="Trying to skip check_goals"),
        )

    pf_alex = svc.check_goals(alex, query="redis")
    with pytest.raises(PreflightTokenError, match="caller"):
        svc.publish_context(
            jordan,
            preflight_token=pf_alex.preflight_token,
            artifact_type=ArtifactType.PROBLEM_SPEC,
            title="Stolen token",
            domain_tags=["redis"],
            structured_body=StructuredArtifactBody(context="Using someone else's token"),
        )


def test_optimistic_concurrency_and_idempotency(tmp_path) -> None:
    svc = _make_service(tmp_path)
    alex = CallerPrincipal(user_id="alex", agent_id="a1")
    jordan = CallerPrincipal(user_id="jordan", agent_id="j1")

    pf_a = svc.check_goals(alex)
    created = svc.publish_context(
        alex,
        preflight_token=pf_a.preflight_token,
        artifact_type=ArtifactType.PROBLEM_SPEC,
        title="Cache memory ceiling",
        domain_tags=["redis", "cache"],
        structured_body=StructuredArtifactBody(context="Initial spec"),
        idempotency_key="idem-create-1",
    )
    assert created.goal.revision == 1
    assert not created.idempotent_replay

    # Identical retry returns exact same goal/artifact cleanly.
    replayed = svc.publish_context(
        alex,
        preflight_token=pf_a.preflight_token,
        artifact_type=ArtifactType.PROBLEM_SPEC,
        title="Cache memory ceiling",
        domain_tags=["redis", "cache"],
        structured_body=StructuredArtifactBody(context="Initial spec"),
        idempotency_key="idem-create-1",
    )
    assert replayed.idempotent_replay is True
    assert replayed.goal.goal_id == created.goal.goal_id

    # Reusing same idempotency key with a different payload raises IdempotencyConflictError.
    with pytest.raises(IdempotencyConflictError):
        svc.publish_context(
            alex,
            preflight_token=pf_a.preflight_token,
            artifact_type=ArtifactType.PROBLEM_SPEC,
            title="Different goal",
            domain_tags=["redis"],
            structured_body=StructuredArtifactBody(context="Tampered payload"),
            idempotency_key="idem-create-1",
        )

    pf_j = svc.check_goals(jordan)
    updated = svc.publish_context(
        jordan,
        preflight_token=pf_j.preflight_token,
        goal_id=created.goal.goal_id,
        expected_revision=1,
        artifact_type=ArtifactType.PROPOSAL,
        structured_body=StructuredArtifactBody(context="Proposal at rev 1"),
    )
    assert updated.goal.revision == 2

    with pytest.raises(RevisionConflictError) as exc_info:
        svc.publish_context(
            alex,
            preflight_token=pf_a.preflight_token,
            goal_id=created.goal.goal_id,
            expected_revision=1,
            artifact_type=ArtifactType.PROPOSAL,
            structured_body=StructuredArtifactBody(context="Stale write"),
        )
    assert exc_info.value.current_revision == 2


def test_ttl_decay_preserves_revision_and_sql_visibility_pre_limit(tmp_path) -> None:
    svc = _make_service(tmp_path, similarity_dedup_threshold=0.35)
    alex = CallerPrincipal(user_id="alex", agent_id="a1")
    jordan = CallerPrincipal(user_id="jordan", agent_id="j1")

    pf_j = svc.check_goals(jordan)
    pub_g = svc.publish_context(
        jordan,
        preflight_token=pf_j.preflight_token,
        artifact_type=ArtifactType.PROBLEM_SPEC,
        title="Optimize Redis eviction policy for ad-serving",
        domain_tags=["redis", "cache", "ad-server"],
        visibility=VisibilityScope.TEAM_PUBLIC,
        structured_body=StructuredArtifactBody(context="Evaluating volatile-lfu vs allkeys-lru"),
    )
    assert "caching" in pub_g.goal.domain_tags
    assert "ad-serving" in pub_g.goal.domain_tags

    # Publish 15 newer PRIVATE_ONLY goals by Alex; Jordan's limit=3 search must NOT miss it!
    pf_a = svc.check_goals(alex)
    for i in range(15):
        svc.publish_context(
            alex,
            preflight_token=pf_a.preflight_token,
            artifact_type=ArtifactType.PROBLEM_SPEC,
            title=f"Private Redis note {i}",
            domain_tags=["redis"],
            visibility=VisibilityScope.PRIVATE_ONLY,
            structured_body=StructuredArtifactBody(context=f"Private exploration {i}"),
        )

    bob = CallerPrincipal(user_id="bob", agent_id="b1")
    bob_hits = svc.check_goals(bob, query="redis", limit=3)
    assert [g.goal_id for g in bob_hits.goals] == [pub_g.goal.goal_id]

    # Overlapping goal creation still triggers similarity warning.
    g2 = svc.publish_context(
        jordan,
        preflight_token=pf_j.preflight_token,
        artifact_type=ArtifactType.PROBLEM_SPEC,
        title="Redis cache eviction redesign",
        domain_tags=["redis", "caching"],
        structured_body=StructuredArtifactBody(context="Second overlapping exploration"),
    )
    assert any(m.goal_id == pub_g.goal.goal_id for m in g2.similar_goals_warning)

    # TTL decay must mark STALE WITHOUT bumping content revision.
    past = (utc_now() - timedelta(hours=1)).isoformat()
    assert isinstance(svc.store, SQLiteStore)
    with svc.store._lock, svc.store._conn:
        svc.store._conn.execute(
            "UPDATE goals SET ttl_expires_at = ? WHERE goal_id = ?",
            (past, pub_g.goal.goal_id),
        )
    after = svc.check_goals(jordan, query="Redis")
    assert after.decayed_count == 1
    decayed_goal = next(g for g in after.goals if g.goal_id == pub_g.goal.goal_id)
    assert decayed_goal.status == GoalStatus.STALE
    assert decayed_goal.revision == pub_g.goal.revision

    # include_stale=False excludes decayed goal cleanly.
    active_only = svc.check_goals(jordan, query="Redis", include_stale=False)
    assert all(g.goal_id != pub_g.goal.goal_id for g in active_only.goals)


def test_concurrent_consume_grant_is_strictly_single_use(tmp_path) -> None:
    svc = _make_service(tmp_path)
    alex = CallerPrincipal(
        user_id="alex", agent_id="a1", scopes=["agent:read", "agent:write", "human:confirm"]
    )
    jordan = CallerPrincipal(user_id="jordan", agent_id="j1", scopes=["agent:read", "agent:write"])

    pf = svc.check_goals(alex)
    pub = svc.publish_context(
        alex,
        preflight_token=pf.preflight_token,
        artifact_type=ArtifactType.PROPOSAL,
        title="Eviction policy",
        domain_tags=["redis"],
        structured_body=StructuredArtifactBody(context="Switch to volatile-lfu"),
    )

    pending = svc.request_clarification(
        jordan,
        goal_id=pub.goal.goal_id,
        artifact_id=pub.artifact.artifact_id,
        question="What peak QPS triggered fragmentation?",
        reason="Need spike context",
    )
    assert pending.status == GrantStatus.PENDING_CONSENT

    # Requester cannot self-approve.
    with pytest.raises(AuthorizationError):
        svc.resolve_clarification_grant(
            jordan, grant_id=pending.grant_id, approve=True, response_extract="nope"
        )

    approved = svc.resolve_clarification_grant(
        alex,
        grant_id=pending.grant_id,
        approve=True,
        response_extract="Spike was 420k QPS; key sk-ant-1234567890abcdef",
    )
    assert approved.status == GrantStatus.APPROVED
    assert "sk-ant-" not in (approved.response_extract or "")

    # Race 8 concurrent threads against store.consume_grant -> ONLY ONE succeeds.
    now = utc_now()
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(
            pool.map(
                lambda _: svc.store.consume_grant(alex.workspace_id, pending.grant_id, now),
                range(8),
            )
        )
    successes = [r for r in results if r is not None]
    assert len(successes) == 1
    assert successes[0].status == GrantStatus.CONSUMED
    assert "420k QPS" in (successes[0].response_extract or "")

    # Extract must also be scrubbed from persistent storage after consumption.
    persisted = svc.store.get_grant(alex.workspace_id, pending.grant_id)
    assert persisted is not None
    assert persisted.status == GrantStatus.CONSUMED
    assert persisted.response_extract is None


def test_concurrent_critiques_and_closed_goal_guards(tmp_path) -> None:
    svc = _make_service(tmp_path, max_critique_rounds=2)
    alex = CallerPrincipal(
        user_id="alex", agent_id="a1", scopes=["agent:read", "agent:write", "human:confirm"]
    )
    jordan = CallerPrincipal(user_id="jordan", agent_id="j1", scopes=["agent:read", "agent:write"])

    pf = svc.check_goals(alex)
    pub = svc.publish_context(
        alex,
        preflight_token=pf.preflight_token,
        artifact_type=ArtifactType.PROPOSAL,
        title="Cache split",
        domain_tags=["redis"],
        structured_body=StructuredArtifactBody(context="Split cache"),
    )

    def _post(i: int):
        return svc.post_critique(
            jordan,
            goal_id=pub.goal.goal_id,
            artifact_id=pub.artifact.artifact_id,
            kind=CritiqueKind.CRITIQUE,
            evidence_ref=f"src/file.py:{i + 1}",
            summary=f"Concurrent critique {i}",
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(_post, range(4)))
    rounds = sorted(c.round_number for c, _ in outcomes)
    assert rounds == [1, 2, 3, 4]
    assert sum(1 for _, esc in outcomes if esc) == 2

    # Confirm cannot downgrade HUMAN_CONFIRMED -> CI_VERIFIED.
    svc.confirm_artifact(
        alex,
        artifact_id=pub.artifact.artifact_id,
        target_state=VerificationState.HUMAN_CONFIRMED,
    )
    ci_bot = CallerPrincipal(user_id="ci-bot", agent_id="ci", scopes=["ci:verify"])
    with pytest.raises(ValueError, match="downgrade"):
        svc.confirm_artifact(
            ci_bot,
            artifact_id=pub.artifact.artifact_id,
            target_state=VerificationState.CI_VERIFIED,
        )

    # Closing goal blocks new agent writes and critiques until reopened by a human.
    svc.record_human_decision(
        alex,
        goal_id=pub.goal.goal_id,
        decision_summary="Close goal",
        rationale="Out of scope",
        new_goal_status=GoalStatus.CLOSED,
    )
    with pytest.raises(ValueError, match="CLOSED"):
        svc.publish_context(
            jordan,
            preflight_token=svc.check_goals(jordan).preflight_token,
            goal_id=pub.goal.goal_id,
            expected_revision=2,
            artifact_type=ArtifactType.PROPOSAL,
            structured_body=StructuredArtifactBody(context="Write after close"),
        )
    with pytest.raises(ValueError, match="CLOSED"):
        _post(99)

    reopened = svc.reopen_goal(alex, goal_id=pub.goal.goal_id, reason="New evidence")
    assert reopened.status == GoalStatus.ACTIVE


def test_list_events_does_not_leak_empty_target_users_or_drop_older_events(tmp_path) -> None:
    svc = _make_service(tmp_path)
    alice = CallerPrincipal(user_id="alice", agent_id="a1")
    bob = CallerPrincipal(user_id="bob", agent_id="b1")
    carol = CallerPrincipal(user_id="carol", agent_id="c1")

    pf_a = svc.check_goals(alice)
    g_a = svc.publish_context(
        alice,
        preflight_token=pf_a.preflight_token,
        artifact_type=ArtifactType.PROBLEM_SPEC,
        title="Shared API goal",
        domain_tags=["api"],
        structured_body=StructuredArtifactBody(context="Shared"),
    )
    # Bob participates so Bob receives an event; Alice creates 10 events for Carol via other goal.
    pf_b = svc.check_goals(bob)
    svc.publish_context(
        bob,
        preflight_token=pf_b.preflight_token,
        goal_id=g_a.goal.goal_id,
        expected_revision=1,
        artifact_type=ArtifactType.PROPOSAL,
        structured_body=StructuredArtifactBody(context="Bob joins"),
    )
    # Now Alice posts an update -> Bob receives ARTIFACT_PUBLISHED.
    svc.publish_context(
        alice,
        preflight_token=pf_a.preflight_token,
        goal_id=g_a.goal.goal_id,
        expected_revision=2,
        artifact_type=ArtifactType.PROPOSAL,
        structured_body=StructuredArtifactBody(context="Alice updates"),
    )

    # Create a private goal owned ONLY by Alice (emits GOAL_CREATED with target_users=["*"]
    # but visibility PRIVATE_ONLY; later private updates have target_users=[]).
    priv = svc.publish_context(
        alice,
        preflight_token=pf_a.preflight_token,
        artifact_type=ArtifactType.PROBLEM_SPEC,
        title="Alice secret project",
        domain_tags=["secret"],
        visibility=VisibilityScope.PRIVATE_ONLY,
        structured_body=StructuredArtifactBody(context="Secret"),
    )
    for idx in range(10):
        svc.publish_context(
            alice,
            preflight_token=pf_a.preflight_token,
            goal_id=priv.goal.goal_id,
            expected_revision=1 + idx,
            artifact_type=ArtifactType.PROPOSAL,
            structured_body=StructuredArtifactBody(context=f"Private update {idx}"),
        )

    bob_events = svc.poll_events(bob, limit=3)
    assert all(e.goal_id == g_a.goal.goal_id for e in bob_events)
    assert len(bob_events) >= 1
    carol_events = svc.poll_events(carol, limit=10)
    assert len(carol_events) >= 1
    assert all(e.goal_id == g_a.goal.goal_id for e in carol_events)
    assert all(e.goal_id != priv.goal.goal_id for e in carol_events)

    # undelivered_only=True drains delivered events cleanly via mark_event_delivered
    first_drain = svc.poll_events(bob, undelivered_only=True, limit=10)
    assert len(first_drain) >= 1
    second_drain = svc.poll_events(bob, undelivered_only=True, limit=10)
    assert second_drain == []

    # RevisionConflictError snapshot carries latest peer proposal summary for 1-turn recovery
    from agentconnect.storage.base import RevisionConflictError

    with pytest.raises(RevisionConflictError) as exc_info:
        svc.publish_context(
            bob,
            preflight_token=pf_b.preflight_token,
            goal_id=g_a.goal.goal_id,
            expected_revision=1,
            artifact_type=ArtifactType.PROPOSAL,
            structured_body=StructuredArtifactBody(context="Stale rev attempt"),
        )
    assert exc_info.value.current_snapshot["latest_proposals"]
