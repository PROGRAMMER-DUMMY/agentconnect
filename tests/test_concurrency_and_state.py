"""Tests for preflight tokens, optimistic concurrency, TTL decay, critiques, and grants."""

from __future__ import annotations

from datetime import timedelta

import pytest

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.models import (
    ArtifactType,
    CallerPrincipal,
    CritiqueKind,
    CritiqueStatus,
    GoalStatus,
    GrantStatus,
    StructuredArtifactBody,
    utc_now,
)
from agentconnect.security.auth import PreflightTokenError
from agentconnect.storage.base import AuthorizationError, RevisionConflictError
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
    atharva = CallerPrincipal(user_id="atharva", agent_id="a1")
    pruthviraj = CallerPrincipal(user_id="pruthviraj", agent_id="p1")

    with pytest.raises(PreflightTokenError):
        svc.publish_context(
            atharva,
            preflight_token=None,
            artifact_type=ArtifactType.PROBLEM_SPEC,
            title="Bypass preflight",
            domain_tags=["redis"],
            structured_body=StructuredArtifactBody(context="Trying to skip check_goals"),
        )

    pf_atharva = svc.check_goals(atharva, query="redis")
    with pytest.raises(PreflightTokenError, match="caller"):
        svc.publish_context(
            pruthviraj,
            preflight_token=pf_atharva.preflight_token,
            artifact_type=ArtifactType.PROBLEM_SPEC,
            title="Stolen token",
            domain_tags=["redis"],
            structured_body=StructuredArtifactBody(context="Using someone else's token"),
        )


def test_optimistic_concurrency_revision_conflict(tmp_path) -> None:
    svc = _make_service(tmp_path)
    atharva = CallerPrincipal(user_id="atharva", agent_id="a1")
    pruthviraj = CallerPrincipal(user_id="pruthviraj", agent_id="p1")

    pf_a = svc.check_goals(atharva)
    created = svc.publish_context(
        atharva,
        preflight_token=pf_a.preflight_token,
        artifact_type=ArtifactType.PROBLEM_SPEC,
        title="Cache memory ceiling",
        domain_tags=["redis", "cache"],
        structured_body=StructuredArtifactBody(context="Initial spec"),
    )
    assert created.goal.revision == 1

    # Pruthviraj updates at revision 1 -> succeeds and bumps revision to 2.
    pf_p = svc.check_goals(pruthviraj)
    updated = svc.publish_context(
        pruthviraj,
        preflight_token=pf_p.preflight_token,
        goal_id=created.goal.goal_id,
        expected_revision=1,
        artifact_type=ArtifactType.PROPOSAL,
        structured_body=StructuredArtifactBody(context="Proposal at rev 1"),
    )
    assert updated.goal.revision == 2

    # Atharva retries with stale expected_revision=1 -> must fail with RevisionConflictError.
    with pytest.raises(RevisionConflictError) as exc_info:
        svc.publish_context(
            atharva,
            preflight_token=pf_a.preflight_token,
            goal_id=created.goal.goal_id,
            expected_revision=1,
            artifact_type=ArtifactType.PROPOSAL,
            structured_body=StructuredArtifactBody(context="Stale write"),
        )
    assert exc_info.value.current_revision == 2


def test_ttl_decay_and_similarity_dedup_warning(tmp_path) -> None:
    svc = _make_service(tmp_path, similarity_dedup_threshold=0.35)
    atharva = CallerPrincipal(user_id="atharva", agent_id="a1")
    pf = svc.check_goals(atharva)

    g1 = svc.publish_context(
        atharva,
        preflight_token=pf.preflight_token,
        artifact_type=ArtifactType.PROBLEM_SPEC,
        title="Optimize Redis eviction policy for ad-serving",
        domain_tags=["redis", "cache", "ad-server"],
        structured_body=StructuredArtifactBody(context="Evaluating volatile-lfu vs allkeys-lru"),
    )
    assert "caching" in g1.goal.domain_tags
    assert "ad-serving" in g1.goal.domain_tags

    # Duplicate/overlapping creation should warn with similar_goals_warning.
    g2 = svc.publish_context(
        atharva,
        preflight_token=pf.preflight_token,
        artifact_type=ArtifactType.PROBLEM_SPEC,
        title="Redis cache eviction redesign",
        domain_tags=["redis", "caching"],
        structured_body=StructuredArtifactBody(context="Second overlapping exploration"),
    )
    assert any(m.goal_id == g1.goal.goal_id for m in g2.similar_goals_warning)

    # Simulate TTL expiration -> check_goals decays ACTIVE -> STALE.
    past = (utc_now() - timedelta(hours=1)).isoformat()
    assert isinstance(svc.store, SQLiteStore)
    with svc.store._lock, svc.store._conn:
        svc.store._conn.execute(
            "UPDATE goals SET ttl_expires_at = ? WHERE goal_id = ?",
            (past, g1.goal.goal_id),
        )
    after = svc.check_goals(atharva, query="Redis")
    assert after.decayed_count == 1
    decayed_goal = next(g for g in after.goals if g.goal_id == g1.goal.goal_id)
    assert decayed_goal.status == GoalStatus.STALE


def test_bounded_critique_escalates_and_nonblocking_clarification_grant(tmp_path) -> None:
    svc = _make_service(tmp_path, max_critique_rounds=2)
    atharva = CallerPrincipal(
        user_id="atharva", agent_id="a1", scopes=["agent:read", "agent:write", "human:confirm"]
    )
    pruthviraj = CallerPrincipal(
        user_id="pruthviraj", agent_id="p1", scopes=["agent:read", "agent:write", "human:confirm"]
    )

    pf = svc.check_goals(atharva)
    pub = svc.publish_context(
        atharva,
        preflight_token=pf.preflight_token,
        artifact_type=ArtifactType.PROPOSAL,
        title="Eviction policy",
        domain_tags=["redis"],
        structured_body=StructuredArtifactBody(context="Switch to volatile-lfu"),
    )

    c1, esc1 = svc.post_critique(
        pruthviraj,
        goal_id=pub.goal.goal_id,
        artifact_id=pub.artifact.artifact_id,
        kind=CritiqueKind.CRITIQUE,
        evidence_ref="src/billing/locks.py:42",
        summary="Billing lock keys have no TTL and will be skipped or impacted",
    )
    assert not esc1 and c1.round_number == 1

    c2, esc2 = svc.post_critique(
        atharva,
        goal_id=pub.goal.goal_id,
        artifact_id=pub.artifact.artifact_id,
        kind=CritiqueKind.QUERY,
        evidence_ref="src/ads/cache.py:19",
        summary="Can billing use a dedicated Redis key prefix?",
    )
    assert not esc2 and c2.round_number == 2

    c3, esc3 = svc.post_critique(
        pruthviraj,
        goal_id=pub.goal.goal_id,
        artifact_id=pub.artifact.artifact_id,
        kind=CritiqueKind.ALTERNATIVE,
        evidence_ref="infra/redis.yaml:88",
        summary="Still deadlocked on cluster split vs prefix isolation",
    )
    assert esc3 is True
    assert c3.status == CritiqueStatus.DISPUTED_NEEDS_HUMAN

    # Non-blocking clarification flow: immediately PENDING_CONSENT.
    pending = svc.request_clarification(
        pruthviraj,
        goal_id=pub.goal.goal_id,
        artifact_id=pub.artifact.artifact_id,
        question="What peak QPS triggered fragmentation?",
        reason="Need spike context before sizing shard",
    )
    assert pending.status == GrantStatus.PENDING_CONSENT
    assert pending.response_extract is None

    # Requester cannot approve their own request; only granter (atharva) can.
    with pytest.raises(AuthorizationError):
        svc.resolve_clarification_grant(
            pruthviraj, grant_id=pending.grant_id, approve=True, response_extract="self-approved"
        )

    approved = svc.resolve_clarification_grant(
        atharva,
        grant_id=pending.grant_id,
        approve=True,
        response_extract="Spike was 420k QPS; leaked key sk-ant-1234567890abcdef",
    )
    assert approved.status == GrantStatus.APPROVED
    assert "sk-ant-" not in (approved.response_extract or "")

    # Single-use consumption by pruthviraj.
    consumed = svc.request_clarification(
        pruthviraj,
        goal_id=pub.goal.goal_id,
        artifact_id=pub.artifact.artifact_id,
        question="What peak QPS triggered fragmentation?",
        reason="Retry after approval",
    )
    assert consumed.status == GrantStatus.CONSUMED
    assert "420k QPS" in (consumed.response_extract or "")

    # Re-requesting creates a fresh PENDING_CONSENT rather than replaying consumed extract.
    second = svc.request_clarification(
        pruthviraj,
        goal_id=pub.goal.goal_id,
        artifact_id=pub.artifact.artifact_id,
        question="Follow-up question",
        reason="Second check",
    )
    assert second.status == GrantStatus.PENDING_CONSENT
