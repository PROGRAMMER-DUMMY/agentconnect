"""End-to-end simulation of multi-agent workflow, semantic diff, and domain vocab."""

from __future__ import annotations

from agentconnect.config import Settings
from agentconnect.core.diff import build_conflict_diff
from agentconnect.core.service import AgentConnectService
from agentconnect.models import (
    ArtifactType,
    CallerPrincipal,
    CritiqueKind,
    CritiqueStatus,
    DecisionStatus,
    GoalStatus,
    StructuredArtifactBody,
    VerificationState,
)
from agentconnect.storage.sqlite_store import SQLiteStore


def test_multi_agent_loop_with_opinions_and_pending_decision(tmp_path) -> None:
    cfg = Settings(
        sqlite_path=tmp_path / "workflow.db",
        secret_key="multi-agent-workflow-test-key-32b!",
        workspace_id="acme-eng",
    )
    svc = AgentConnectService(SQLiteStore(cfg.sqlite_path), cfg)

    alex_agent = CallerPrincipal(
        user_id="alex",
        agent_id="agent-alex-01",
        workspace_id="acme-eng",
        scopes=["agent:read", "agent:write"],
    )
    jordan_agent = CallerPrincipal(
        user_id="jordan",
        agent_id="agent-jordan-01",
        workspace_id="acme-eng",
        scopes=["agent:read", "agent:write"],
    )
    alex_human = alex_agent.model_copy(
        update={
            "agent_id": "human-cli-alex",
            "scopes": ["agent:read", "agent:write", "human:confirm"],
        }
    )

    # Step 1: Alex discusses with his agent and publishes curated spec + human opinion.
    pf_a = svc.check_goals(alex_agent, query="redis eviction", tags=["redis"])
    assert pf_a.goals == []

    pub_a = svc.publish_context(
        alex_agent,
        preflight_token=pf_a.preflight_token,
        artifact_type=ArtifactType.PROPOSAL,
        title="Optimize Redis eviction policy for ad-serving cache",
        summary="Evaluating allkeys-lru vs volatile-lfu under peak QPS",
        domain_tags=["redis", "caching", "ad-serving", "latency"],
        structured_body=StructuredArtifactBody(
            context="Current memory ceiling is 64GB per shard.",
            constraints=["Zero downtime migration", "p99 < 12ms"],
            assumptions=["Cluster runs single-tenant cache workload"],
            proposed_option="Switch to volatile-lfu with 15m TTL",
            open_questions=["Does billing service rely on persistent keys in this cluster?"],
            human_opinion="Prefer staying on a single cluster if operational complexity stays low.",
            evidence_refs=["infra/redis/ad_cache.tf:34"],
        ),
    )
    assert pub_a.artifact.verification_state == VerificationState.AGENT_HYPOTHESIS

    # Synonym query expansion ('pg' / 'cache') still discovers relevant work.
    assert len(svc.check_goals(jordan_agent, query="cache").goals) == 1

    # Step 2: Jordan runs preflight check, discovers Alex's goal, and adds constraints.
    pf_j = svc.check_goals(jordan_agent, query="billing redis", tags=["redis", "billing"])
    assert len(pf_j.goals) == 1
    goal_id = pf_j.goals[0].goal_id

    pub_j = svc.publish_context(
        jordan_agent,
        preflight_token=pf_j.preflight_token,
        goal_id=goal_id,
        expected_revision=pf_j.goals[0].revision,
        artifact_type=ArtifactType.PROPOSAL,
        domain_tags=["billing"],
        structured_body=StructuredArtifactBody(
            context="Billing service shares this Redis cluster for distributed lock keys.",
            constraints=[
                "Zero downtime migration",
                "Billing keys must never be evicted by TTL or LFU",
                "p99 < 14ms",
            ],
            assumptions=["Split cluster required for billing isolation"],
            proposed_option="Key-prefix isolation (billing:* persistent, ads:* volatile-lfu)",
            open_questions=["Can ad-serving handle +1ms from prefix namespace checks?"],
            human_opinion=(
                "Cannot accept billing lock loss; willing to trade ~1-2ms latency for isolation."
            ),
            evidence_refs=["services/billing/lock_store.py:71"],
        ),
    )
    assert pub_j.goal.revision == 2

    # Updating Alex's own proposal must NOT create a self-conflict against his first artifact.
    svc.publish_context(
        alex_agent,
        preflight_token=pf_a.preflight_token,
        goal_id=goal_id,
        expected_revision=2,
        artifact_type=ArtifactType.PROPOSAL,
        structured_body=StructuredArtifactBody(
            context="Updated latency check",
            constraints=["Zero downtime migration", "p99 < 12ms"],
            proposed_option="Switch to volatile-lfu with 15m TTL",
            human_opinion="Still prefer single cluster.",
        ),
    )

    # Human can also set an authenticated human-authored stance directly.
    svc.set_human_opinion(
        alex_human,
        goal_id=goal_id,
        opinion="Okay accepting 14ms p99 only if billing prefix is isolated cleanly.",
        preferred_option="Key-prefix isolation",
    )

    # Step 3 (Before meeting): Diff surfaces overlap, numeric & assumption tensions, and opinions.
    diff = svc.compare_goal(jordan_agent, goal_id)
    assert diff.participants == ["alex", "jordan"]
    assert "Zero downtime migration" in diff.shared_constraints
    assert any("Competing proposals" in c for c in diff.potential_conflicts)
    assert any("12ms" in c and "14ms" in c for c in diff.potential_conflicts)
    assert any("Assumption tension" in c for c in diff.potential_conflicts)
    assert len(diff.human_opinions) == 1
    assert len(diff.open_questions) == 2

    # Desktop chat proposes a PENDING_HUMAN decision draft (must NOT appear in get_decisions yet).
    draft = svc.propose_decision(
        alex_agent,
        goal_id=goal_id,
        decision_summary="Adopt key-prefix isolation with separate eviction policy for ads:* keys",
        rationale="Both engineers agree billing correctness outweighs 1.5ms p99 headroom.",
        accepted_constraints=[
            "billing:* keys must remain persistent",
            "ads:* keys use volatile-lfu 15m TTL",
        ],
        rejected_options=["Global volatile-lfu without prefix isolation"],
        resolved_questions={
            "Does billing service rely on persistent keys in this cluster?": "Yes, under billing:*",
        },
    )
    assert draft.status == DecisionStatus.PENDING_HUMAN
    assert svc.get_decisions(jordan_agent, goal_id, since_revision=0) == []

    # Step 4 (Human 1-click confirmation) + Step 5 eliminated.
    confirmed_art = svc.confirm_artifact(
        alex_human,
        artifact_id=pub_j.artifact.artifact_id,
        target_state=VerificationState.HUMAN_CONFIRMED,
    )
    assert confirmed_art.verification_state == VerificationState.HUMAN_CONFIRMED

    confirmed_dec = svc.confirm_decision(
        alex_human,
        decision_id=draft.decision_id,
        approve=True,
        new_goal_status=GoalStatus.CONVERGED,
    )
    assert confirmed_dec.status == DecisionStatus.HUMAN_CONFIRMED
    assert confirmed_dec.goal_revision == 4

    decisions_for_j = svc.get_decisions(jordan_agent, goal_id, since_revision=3)
    assert len(decisions_for_j) == 1
    assert decisions_for_j[0].decided_by == "alex"

    after_diff = svc.compare_goal(alex_agent, goal_id)
    assert after_diff.goal_status == GoalStatus.CONVERGED
    assert len(after_diff.open_questions) == 1
    assert not any("Competing proposals" in c for c in after_diff.potential_conflicts)


def test_semantic_diff_eliminates_compatible_false_positives(tmp_path) -> None:
    cfg = Settings(sqlite_path=tmp_path / "diff.db", secret_key="diff-test-secret-32-bytes-long!!")
    svc = AgentConnectService(SQLiteStore(cfg.sqlite_path), cfg)
    alice = CallerPrincipal(
        user_id="alice", agent_id="a1", scopes=["agent:read", "agent:write", "human:confirm"]
    )
    bob = CallerPrincipal(user_id="bob", agent_id="b1")

    pf_a = svc.check_goals(alice)
    g = svc.publish_context(
        alice,
        preflight_token=pf_a.preflight_token,
        artifact_type=ArtifactType.PROPOSAL,
        title="Migrate Postgres schema",
        domain_tags=["postgresql", "pg"],
        structured_body=StructuredArtifactBody(
            context="Zero downtime migration",
            constraints=["Zero downtime migration for Redis", "Zero downtime"],
            proposed_option="Online migration",
        ),
    )
    svc.publish_context(
        bob,
        preflight_token=svc.check_goals(bob).preflight_token,
        goal_id=g.goal.goal_id,
        expected_revision=1,
        artifact_type=ArtifactType.PROPOSAL,
        structured_body=StructuredArtifactBody(
            context="Compatible view",
            constraints=["Zero downtime migration on Redis", "Minimize downtime"],
            proposed_option="Online migration",
        ),
    )
    diff = build_conflict_diff(
        svc.store.get_goal(cfg.workspace_id, g.goal.goal_id),  # type: ignore[arg-type]
        svc.store.list_artifacts(cfg.workspace_id, g.goal.goal_id),
        [],
        [],
    )
    assert diff.potential_conflicts == []

    # Also test critique acknowledgement flow.
    c1, _ = svc.post_critique(
        bob,
        goal_id=g.goal.goal_id,
        artifact_id=g.artifact.artifact_id,
        kind=CritiqueKind.CRITIQUE,
        evidence_ref="db/mig.sql:1",
        summary="Check table lock",
    )
    acked = svc.acknowledge_critique(alice, critique_id=c1.critique_id)
    assert acked.status == CritiqueStatus.ACKNOWLEDGED


def test_same_user_distinct_agents_conflict_diff(tmp_path) -> None:
    cfg = Settings(
        sqlite_path=tmp_path / "solo_multi.db",
        secret_key="solo-multi-ai-secret-key-at-least-32b!",
        workspace_id="acme-solo",
    )
    svc = AgentConnectService(SQLiteStore(cfg.sqlite_path), cfg)

    alex_claude = CallerPrincipal(
        user_id="alex",
        agent_id="claude-web",
        workspace_id="acme-solo",
        scopes=["agent:read", "agent:write"],
    )
    alex_gemini = CallerPrincipal(
        user_id="alex",
        agent_id="gemini-web",
        workspace_id="acme-solo",
        scopes=["agent:read", "agent:write"],
    )

    pf1 = svc.check_goals(alex_claude)
    first = svc.publish_context(
        alex_claude,
        preflight_token=pf1.preflight_token,
        artifact_type=ArtifactType.PROPOSAL,
        title="Adopt Redis write-through cache",
        domain_tags=["redis", "cache"],
        structured_body=StructuredArtifactBody(
            context="Improve read latency on hot profiles",
            constraints=["p99 < 15ms", "Stay on Redis Cluster"],
            proposed_option="Write-through Redis Cluster",
        ),
    )

    # Same user + same agent revising its own proposal must NOT self-conflict.
    svc.publish_context(
        alex_claude,
        preflight_token=svc.check_goals(alex_claude).preflight_token,
        goal_id=first.goal.goal_id,
        expected_revision=1,
        artifact_type=ArtifactType.PROPOSAL,
        structured_body=StructuredArtifactBody(
            context="Tighten TTL bounds",
            constraints=["p99 < 15ms", "Stay on Redis Cluster"],
            proposed_option="Write-through Redis Cluster with short TTL",
        ),
    )
    same_agent_diff = svc.compare_goal(alex_claude, first.goal.goal_id)
    assert same_agent_diff.potential_conflicts == []

    # Same user + DIFFERENT agent proposing another option DOES surface conflict + metric diff.
    svc.publish_context(
        alex_gemini,
        preflight_token=svc.check_goals(alex_gemini).preflight_token,
        goal_id=first.goal.goal_id,
        expected_revision=2,
        artifact_type=ArtifactType.PROPOSAL,
        structured_body=StructuredArtifactBody(
            context="Reduce infra ops overhead",
            constraints=["p99 < 20ms", "Keep read latency low"],
            proposed_option="Read-aside Memcached layer",
        ),
    )
    multi_diff = svc.compare_goal(alex_gemini, first.goal.goal_id)
    assert multi_diff.participants == ["alex"]
    assert "alex (claude-web)" in multi_diff.unique_constraints_by_user
    assert "alex (gemini-web)" in multi_diff.unique_constraints_by_user
    assert any("Competing proposals" in c for c in multi_diff.potential_conflicts)
    assert any(
        "Constraint tension (alex (claude-web) vs alex (gemini-web))" in c
        and "p99 < 15ms" in c
        and "p99 < 20ms" in c
        for c in multi_diff.potential_conflicts
    )


def test_semantic_diff_cross_unit_metrics_stemming_and_human_opinions(tmp_path) -> None:
    from agentconnect.core.vocab import expand_query_terms
    from agentconnect.models import HumanOpinion

    expanded = expand_query_terms("retrying shards throttling")
    assert expanded is not None
    assert "retries" in expanded and "sharding" in expanded and "rate-limiting" in expanded

    cfg = Settings(
        sqlite_path=tmp_path / "phase3.db", secret_key="phase3-diff-secret-key-32-bytes!!"
    )
    svc = AgentConnectService(SQLiteStore(cfg.sqlite_path), cfg)
    alice = CallerPrincipal(
        user_id="alice",
        agent_id="claude-web",
        scopes=["agent:read", "agent:write", "human:confirm"],
    )
    bob = CallerPrincipal(
        user_id="bob", agent_id="gemini-web", scopes=["agent:read", "agent:write", "human:confirm"]
    )
    pub = svc.publish_context(
        alice,
        preflight_token=svc.check_goals(alice).preflight_token,
        artifact_type=ArtifactType.PROPOSAL,
        title="Checkout rate limiter",
        domain_tags=["throttling"],
        structured_body=StructuredArtifactBody(
            context="Enforce strict p99",
            constraints=["p99 < 50ms", "fail-closed policy"],
            proposed_option="Token bucket",
        ),
    )
    svc.publish_context(
        bob,
        preflight_token=svc.check_goals(bob).preflight_token,
        goal_id=pub.goal.goal_id,
        expected_revision=1,
        artifact_type=ArtifactType.PROPOSAL,
        structured_body=StructuredArtifactBody(
            context="Prefer permissive degradation",
            constraints=["p99 < 0.2s", "fail-open fallback"],
            proposed_option="Token bucket",
        ),
    )
    diff = build_conflict_diff(
        svc.store.get_goal(cfg.workspace_id, pub.goal.goal_id),  # type: ignore[arg-type]
        svc.store.list_artifacts(cfg.workspace_id, pub.goal.goal_id),
        [],
        [],
        opinions=[
            HumanOpinion(
                opinion_id="OP-1",
                goal_id=pub.goal.goal_id,
                workspace_id=cfg.workspace_id,
                user_id="alice",
                opinion="Prefer strict limiter",
                preferred_option="Token bucket",
                created_at=pub.goal.created_at,
                updated_at=pub.goal.updated_at,
            ),
            HumanOpinion(
                opinion_id="OP-2",
                goal_id=pub.goal.goal_id,
                workspace_id=cfg.workspace_id,
                user_id="bob",
                opinion="Prefer sliding window",
                preferred_option="Sliding window",
                created_at=pub.goal.created_at,
                updated_at=pub.goal.updated_at,
            ),
        ],
    )
    assert any("50ms" in c and "0.2s" in c for c in diff.potential_conflicts)
    assert any("fail-closed" in c and "fail-open" in c for c in diff.potential_conflicts)
    assert any("Divergent human preferences" in c for c in diff.potential_conflicts)


def test_metric_names_and_operators():
    from agentconnect.core.diff import _constraints_conflict, _extract_metrics

    assert _extract_metrics("p95 latency under 20ms") == {"latency": ("<", 20, "ms")}
    for word, op in (
        ("under", "<"),
        ("below", "<"),
        ("over", ">"),
        ("above", ">"),
        ("max", "<="),
        ("min", ">="),
    ):
        assert not _constraints_conflict(f"latency {op} 50ms", f"latency {word} 50ms")
