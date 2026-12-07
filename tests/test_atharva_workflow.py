"""End-to-end simulation of Atharva & Pruthviraj workflow, semantic diff, and vocab."""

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


def test_atharva_pruthviraj_loop_with_opinions_and_pending_decision(tmp_path) -> None:
    cfg = Settings(
        sqlite_path=tmp_path / "pubmatic.db",
        secret_key="pubmatic-workflow-test-key-32bytes!",
        workspace_id="pubmatic-eng",
    )
    svc = AgentConnectService(SQLiteStore(cfg.sqlite_path), cfg)

    atharva_agent = CallerPrincipal(
        user_id="atharva",
        agent_id="agent-atharva-01",
        workspace_id="pubmatic-eng",
        scopes=["agent:read", "agent:write"],
    )
    pruthviraj_agent = CallerPrincipal(
        user_id="pruthviraj",
        agent_id="agent-pruthviraj-01",
        workspace_id="pubmatic-eng",
        scopes=["agent:read", "agent:write"],
    )
    atharva_human = atharva_agent.model_copy(
        update={
            "agent_id": "human-cli-atharva",
            "scopes": ["agent:read", "agent:write", "human:confirm"],
        }
    )

    # Step 1: Atharva discusses with his agent and publishes curated spec + human opinion.
    pf_a = svc.check_goals(atharva_agent, query="redis eviction", tags=["redis"])
    assert pf_a.goals == []

    pub_a = svc.publish_context(
        atharva_agent,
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
    assert len(svc.check_goals(pruthviraj_agent, query="cache").goals) == 1

    # Step 2: Pruthviraj runs preflight check, discovers Atharva's goal, and adds constraints.
    pf_p = svc.check_goals(pruthviraj_agent, query="billing redis", tags=["redis", "billing"])
    assert len(pf_p.goals) == 1
    goal_id = pf_p.goals[0].goal_id

    pub_p = svc.publish_context(
        pruthviraj_agent,
        preflight_token=pf_p.preflight_token,
        goal_id=goal_id,
        expected_revision=pf_p.goals[0].revision,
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
    assert pub_p.goal.revision == 2

    # Updating Atharva's own proposal must NOT create a self-conflict against his first artifact.
    svc.publish_context(
        atharva_agent,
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
        atharva_human,
        goal_id=goal_id,
        opinion="Okay accepting 14ms p99 only if billing prefix is isolated cleanly.",
        preferred_option="Key-prefix isolation",
    )

    # Step 3 (Before meeting): Diff surfaces overlap, numeric & assumption tensions, and opinions.
    diff = svc.compare_goal(pruthviraj_agent, goal_id)
    assert diff.participants == ["atharva", "pruthviraj"]
    assert "Zero downtime migration" in diff.shared_constraints
    assert any("Competing proposals" in c for c in diff.potential_conflicts)
    assert any("12ms" in c and "14ms" in c for c in diff.potential_conflicts)
    assert any("Assumption tension" in c for c in diff.potential_conflicts)
    assert len(diff.human_opinions) == 1
    assert len(diff.open_questions) == 2

    # Desktop chat proposes a PENDING_HUMAN decision draft (must NOT appear in get_decisions yet).
    draft = svc.propose_decision(
        atharva_agent,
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
    assert svc.get_decisions(pruthviraj_agent, goal_id, since_revision=0) == []

    # Step 4 (Human 1-click confirmation) + Step 5 eliminated.
    confirmed_art = svc.confirm_artifact(
        atharva_human,
        artifact_id=pub_p.artifact.artifact_id,
        target_state=VerificationState.HUMAN_CONFIRMED,
    )
    assert confirmed_art.verification_state == VerificationState.HUMAN_CONFIRMED

    confirmed_dec = svc.confirm_decision(
        atharva_human,
        decision_id=draft.decision_id,
        approve=True,
        new_goal_status=GoalStatus.CONVERGED,
    )
    assert confirmed_dec.status == DecisionStatus.HUMAN_CONFIRMED
    assert confirmed_dec.goal_revision == 4

    decisions_for_p = svc.get_decisions(pruthviraj_agent, goal_id, since_revision=3)
    assert len(decisions_for_p) == 1
    assert decisions_for_p[0].decided_by == "atharva"

    after_diff = svc.compare_goal(atharva_agent, goal_id)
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
