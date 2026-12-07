"""End-to-end simulation of the Atharva & Pruthviraj workflow."""

from __future__ import annotations

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.models import (
    ArtifactType,
    CallerPrincipal,
    GoalStatus,
    StructuredArtifactBody,
    VerificationState,
)
from agentconnect.storage.sqlite_store import SQLiteStore


def test_atharva_pruthviraj_loop_eliminates_step3_dump_and_step5_reprompt(tmp_path) -> None:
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
            constraints=["Zero downtime migration", "p99 latency must stay < 12ms"],
            proposed_option="Switch to volatile-lfu with 15m TTL",
            open_questions=["Does billing service rely on persistent keys in this cluster?"],
            human_opinion="Prefer staying on a single cluster if operational complexity stays low.",
            evidence_refs=["infra/redis/ad_cache.tf:34"],
        ),
    )
    assert pub_a.artifact.verification_state == VerificationState.AGENT_HYPOTHESIS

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
            ],
            proposed_option="Key-prefix isolation (billing:* persistent, ads:* volatile-lfu)",
            open_questions=["Can ad-serving handle +1ms from prefix namespace checks?"],
            human_opinion=(
                "Cannot accept billing lock loss; willing to trade ~1-2ms latency for isolation."
            ),
            evidence_refs=["services/billing/lock_store.py:71"],
        ),
    )
    assert pub_p.goal.revision == 2

    # Step 3 (Before meeting): Diff surfaces overlap, options, and both human opinions.
    diff = svc.compare_goal(pruthviraj_agent, goal_id)
    assert diff.participants == ["atharva", "pruthviraj"]
    assert "Zero downtime migration" in diff.shared_constraints
    assert any("Competing proposals" in c for c in diff.potential_conflicts)
    assert len(diff.open_questions) == 2
    assert any("single cluster" in (p.human_opinion or "") for p in diff.proposals)
    assert any("1-2ms latency" in (p.human_opinion or "") for p in diff.proposals)

    # Step 4 (Human sync): Atharva confirms Pruthviraj's findings and records HumanDecision delta.
    confirmed_art = svc.confirm_artifact(
        atharva_human,
        artifact_id=pub_p.artifact.artifact_id,
        target_state=VerificationState.HUMAN_CONFIRMED,
    )
    assert confirmed_art.verification_state == VerificationState.HUMAN_CONFIRMED
    assert confirmed_art.confirmed_by == "atharva"

    decision = svc.record_human_decision(
        atharva_human,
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
        new_goal_status=GoalStatus.CONVERGED,
    )
    assert decision.goal_revision == 3

    # Step 5 eliminated: Both agents pull the decision delta without manual re-explanation.
    decisions_for_p = svc.get_decisions(pruthviraj_agent, goal_id, since_revision=2)
    assert len(decisions_for_p) == 1
    assert decisions_for_p[0].decided_by == "atharva"
    assert "billing:*" in decisions_for_p[0].accepted_constraints[0]

    after_diff = svc.compare_goal(atharva_agent, goal_id)
    assert after_diff.goal_status == GoalStatus.CONVERGED
    assert len(after_diff.open_questions) == 1  # Answered question cleared automatically.

    events_p = svc.poll_events(pruthviraj_agent)
    assert any(e.event_type == "DECISION_RECORDED" for e in events_p)
