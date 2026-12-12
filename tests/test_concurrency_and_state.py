"""Tests for concurrency races, OCC, TTL decay, idempotency, lifecycle, and SQL visibility."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest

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


def test_preflight_token_required_and_user_bound(make_service) -> None:
    svc = make_service(require_preflight_token=True)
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


def test_optimistic_concurrency_and_idempotency(make_service) -> None:
    svc = make_service()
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


def test_ttl_decay_preserves_revision_and_sql_visibility_pre_limit(make_service) -> None:
    svc = make_service(similarity_dedup_threshold=0.35)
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


def test_concurrent_consume_grant_is_strictly_single_use(make_service) -> None:
    svc = make_service()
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


def test_concurrent_critiques_and_closed_goal_guards(make_service) -> None:
    svc = make_service(max_critique_rounds=2)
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

    assert all(g.goal_id != pub.goal.goal_id for g in svc.check_goals(alex).goals)
    reopened = svc.reopen_goal(alex, goal_id=pub.goal.goal_id, reason="New evidence")
    assert reopened.status == GoalStatus.ACTIVE


def test_list_events_does_not_leak_empty_target_users_or_drop_older_events(make_service) -> None:
    svc = make_service()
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


def _publish(svc, user, **overrides):
    args = dict(
        artifact_type=ArtifactType.PROPOSAL,
        title="Shared cache design",
        structured_body=StructuredArtifactBody(context="Keep Redis"),
    )
    return svc.publish_context(
        user, preflight_token=svc.check_goals(user).preflight_token, **(args | overrides)
    )


def test_idempotency_is_private_and_hashes_all_fields(make_service):
    svc = make_service()
    alice, bob = CallerPrincipal(user_id="alice"), CallerPrincipal(user_id="bob")
    args = dict(idempotency_key="key", visibility=VisibilityScope.PRIVATE_ONLY)
    with ThreadPoolExecutor(max_workers=2) as pool:
        retries = list(pool.map(lambda _: _publish(svc, alice, **args), range(2)))
    assert sorted(r.idempotent_replay for r in retries) == [False, True]
    assert _publish(svc, bob, **args).goal.owner_user == "bob"
    for changed in (
        dict(visibility=VisibilityScope.TEAM_PUBLIC),
        dict(keywords=["new"]),
        dict(acl_principals=["user:bob"]),
        dict(external_ref="ref"),
        dict(domain_tags=["api"]),
    ):
        with pytest.raises(IdempotencyConflictError):
            _publish(svc, alice, **(args | changed))
    crit = dict(
        goal_id=retries[0].goal.goal_id,
        artifact_id=retries[0].artifact.artifact_id,
        kind=CritiqueKind.CRITIQUE,
        evidence_ref="test",
        summary="review",
        idempotency_key="c",
    )
    svc.post_critique(alice, **crit)
    with pytest.raises(IdempotencyConflictError):
        svc.post_critique(alice, **crit, proposed_alternative="other")


def test_outbox_per_user_cursor_and_retention(make_service):
    svc = make_service()
    alice, bob, carol = [CallerPrincipal(user_id=u) for u in ("alice", "bob", "carol")]
    _publish(svc, alice, idempotency_key="one")
    _publish(svc, alice)
    page = svc.poll_events(bob, undelivered_only=True, limit=1)
    assert len(page) == 1
    rest = svc.poll_events(bob, undelivered_only=True)
    assert len(rest) == 1 and rest[0].event_id != page[0].event_id
    assert svc.poll_events(bob, undelivered_only=True) == []
    assert len(svc.poll_events(carol, undelivered_only=True)) == 2
    pending = svc.store.claim_pending_events(alice.workspace_id, "worker", utc_now())
    assert len(pending) == 2 and all(e.delivery_attempts == 0 for e in pending)
    late = page[0].model_copy(update={"event_id": "EVT-000000000000000000000000"})
    svc.store.append_event(late)
    assert [e.event_id for e in svc.poll_events(bob, undelivered_only=True)] == [late.event_id]
    assert svc.poll_events(bob, undelivered_only=True) == []
    svc.store.mark_target_delivered(page[0].event_id, "target", utc_now())
    svc.store.purge_retention(utc_now() + timedelta(days=15))
    assert not svc.store.list_events(alice.workspace_id)
    assert not svc.store.is_target_delivered(page[0].event_id, "target")
    assert not _publish(svc, alice, idempotency_key="one").idempotent_replay


def test_goal_owner_permissions_acl_and_preflight(make_service):
    svc = make_service(secret_policy="reject")
    alice = CallerPrincipal(user_id="alice")
    bob = CallerPrincipal(
        user_id="bob@acme.com", scopes=["agent:read", "agent:write", "human:confirm"]
    )
    acl = ["user:bob@acme.com"]
    pub = _publish(
        svc,
        alice,
        visibility=VisibilityScope.PROJECT_ACL,
        acl_principals=acl,
        domain_tags=["redis"],
    )
    goal_id = pub.goal.goal_id
    assert pub.goal.acl_principals == acl
    updated = _publish(
        svc, bob, goal_id=goal_id, expected_revision=1, summary="Changed", domain_tags=["api"]
    )
    assert updated.goal.summary == pub.goal.summary and set(updated.goal.domain_tags) == {
        "redis",
        "api",
    }
    with pytest.raises(AuthorizationError):
        svc.update_goal_acl(bob, goal_id=goal_id, visibility=VisibilityScope.TEAM_PUBLIC)
    with pytest.raises(ValueError, match="ACL"):
        svc.update_goal_acl(
            alice,
            goal_id=goal_id,
            visibility=VisibilityScope.PROJECT_ACL,
            acl_principals=["user:bad name"],
        )
    assert (
        svc.update_goal_acl(
            alice, goal_id=goal_id, visibility=VisibilityScope.PROJECT_ACL, acl_principals=acl
        ).acl_principals
        == acl
    )
    with pytest.raises(ValueError, match="reopened"):
        svc.reopen_goal(bob, goal_id=goal_id, reason="Already active")
    with pytest.raises(AuthorizationError):
        svc.reopen_goal(
            CallerPrincipal(user_id="alice", scopes=["ci:verify"]), goal_id=goal_id, reason="Retry"
        )
    with pytest.raises(PreflightTokenError):
        svc.publish_context(
            CallerPrincipal(user_id="alice", agent_id="other"),
            preflight_token=svc.check_goals(alice).preflight_token,
            artifact_type=ArtifactType.PROPOSAL,
            title="Another agent",
            structured_body=StructuredArtifactBody(context="Invalid"),
        )


def test_trace_reads_preserve_state_and_private_answers(make_service):
    svc = make_service()
    alice = CallerPrincipal(user_id="alice", scopes=["agent:read", "agent:write", "human:confirm"])
    bob = CallerPrincipal(user_id="bob")
    pub = _publish(svc, alice)
    goal_id = pub.goal.goal_id
    target = dict(goal_id=goal_id, artifact_id=pub.artifact.artifact_id)
    svc.post_critique(
        bob, **target, kind=CritiqueKind.QUERY, summary="Check expiry", evidence_ref="ttl-test"
    )
    grant = svc.request_clarification(
        bob, **target, question="Which TTL?", reason="Compare estimates"
    )
    svc.resolve_clarification_grant(
        alice, grant_id=grant.grant_id, approve=True, response_extract="Private answer"
    )

    before = svc.store._conn.total_changes
    for viewer in (alice, bob):
        trace = svc.trace_workspace(viewer, goal_id, None)["trace"]
        assert trace["critiques"][0]["artifact_id"] == trace["proposals"][0]["artifact_id"]
        (question,) = trace["clarifications"]
        assert question["question"] == "Which TTL?" and "response_extract" not in question
    carol = CallerPrincipal(user_id="carol", scopes=["agent:read"])
    assert svc.trace_workspace(carol, None, "cache")["trace"]["clarifications"] == []
    with pytest.raises(AuthorizationError):
        svc.trace_workspace(CallerPrincipal(user_id="bob", scopes=["agent:write"]), goal_id, None)
    assert svc.store._conn.total_changes == before
    assert (
        svc.request_clarification(
            bob, **target, question="Which TTL?", reason="Compare estimates"
        ).response_extract
        == "Private answer"
    )


def test_grant_limits_and_dispute_threshold(make_service):
    svc = make_service(max_critique_rounds=1)
    alice = CallerPrincipal(user_id="alice", scopes=["admin:*"])
    bob = CallerPrincipal(user_id="bob")
    pub = _publish(svc, alice)
    target = dict(goal_id=pub.goal.goal_id, artifact_id=pub.artifact.artifact_id)
    with pytest.raises(AuthorizationError):
        svc.request_clarification(
            CallerPrincipal(user_id="bob", scopes=["agent:read"]),
            **target,
            question="Why?",
            reason="Research",
        )
    for i in range(3):
        pending = svc.request_clarification(bob, **target, question=f"Why {i}?", reason="Research")
    with pytest.raises(ValueError, match="3 pending"):
        svc.request_clarification(bob, **target, question="Why more?", reason="Research")
    svc.resolve_clarification_grant(
        alice, grant_id=pending.grant_id, approve=True, response_extract="Read once"
    )
    assert all(g.response_extract is None for g in svc.list_visible_grants(bob))
    other = svc.request_clarification(bob, **target, question="Why 0?", reason="Research")
    assert other.question == "Why 0?" and other.response_extract is None
    assert (
        svc.request_clarification(
            bob, **target, question="Why 2?", reason="Research"
        ).response_extract
        == "Read once"
    )

    def post(ref):
        return svc.post_critique(
            bob, **target, kind=CritiqueKind.CRITIQUE, summary="Review", evidence_ref=ref
        )

    first, _ = post("ref1")
    svc.acknowledge_critique(alice, critique_id=first.critique_id)
    assert not post("ref2")[1]
    assert not post("ref2")[1]
    assert post("ref3")[1]


def test_shared_oauth_client_revocation_is_atomic(make_service):
    store = make_service().store
    store.put_oauth_record("oauth_client", "shared", {"client_id": "shared"})
    for user in ("alice", "bob"):
        store.put_oauth_record("oauth_refresh", user, {"client_id": "shared", "subject": user})
    with pytest.raises(AuthorizationError):
        store.revoke_oauth_client("shared", "alice")
    assert store.get_oauth_record("oauth_refresh", "alice")
    assert store.consume_oauth_record("oauth_refresh", "bob")
    assert store.revoke_oauth_client("shared", "alice") == (1, 1)
