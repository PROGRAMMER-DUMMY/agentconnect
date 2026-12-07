"""Deterministic Constraint, Opinion, and Proposal Diff Engine (Step 3 preparation)."""

from __future__ import annotations

import re

from agentconnect.models import (
    Artifact,
    ConflictDiff,
    CritiqueEntry,
    CritiqueStatus,
    Goal,
    HumanDecision,
    ProposalSummary,
)

_NEGATION_RE = re.compile(r"\b(no|not|never|must not|cannot|avoid|disable|zero)\b", re.I)


def _normalize_clause(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower())


def _extract_topic_words(text: str) -> set[str]:
    stop = {"must", "should", "with", "that", "this", "from", "into", "under", "avoid", "never"}
    return {w for w in re.findall(r"[a-z0-9_-]{3,}", text.lower()) if w not in stop}


def build_conflict_diff(
    goal: Goal,
    artifacts: list[Artifact],
    critiques: list[CritiqueEntry],
    decisions: list[HumanDecision],
) -> ConflictDiff:
    """Compare all artifacts on a goal to surface overlaps, clashes, and human opinions."""
    participants = sorted({a.author_user for a in artifacts} | {goal.owner_user})

    constraints_by_user: dict[str, list[str]] = {}
    clause_users: dict[str, set[str]] = {}
    clause_display: dict[str, str] = {}
    all_questions: list[str] = []
    seen_q: set[str] = set()
    proposals: list[ProposalSummary] = []

    for art in artifacts:
        body = art.structured_body
        user_list = constraints_by_user.setdefault(art.author_user, [])
        for c in body.constraints:
            if c not in user_list:
                user_list.append(c)
            norm = _normalize_clause(c)
            clause_users.setdefault(norm, set()).add(art.author_user)
            clause_display.setdefault(norm, c)

        for q in body.open_questions:
            nq = _normalize_clause(q)
            if nq not in seen_q:
                seen_q.add(nq)
                all_questions.append(q)

        proposals.append(
            ProposalSummary(
                artifact_id=art.artifact_id,
                type=art.type,
                author_user=art.author_user,
                author_agent=art.author_agent,
                verification_state=art.verification_state,
                confirmed_by=art.confirmed_by,
                revision=art.revision,
                proposed_option=body.proposed_option,
                human_opinion=body.human_opinion,
                constraints=body.constraints,
                assumptions=body.assumptions,
                open_questions=body.open_questions,
                evidence_refs=body.evidence_refs,
            )
        )

    shared_constraints = [
        clause_display[norm] for norm, users in clause_users.items() if len(users) > 1
    ]
    shared_norms = {_normalize_clause(s) for s in shared_constraints}
    unique_by_user = {
        user: [c for c in items if _normalize_clause(c) not in shared_norms]
        for user, items in constraints_by_user.items()
    }

    potential_conflicts: list[str] = []

    # 1. Surface divergent proposed options across contributors.
    distinct_options = [
        (p.author_user, p.proposed_option)
        for p in proposals
        if p.proposed_option and p.proposed_option.strip()
    ]
    if len({opt.strip().lower() for _, opt in distinct_options}) > 1:
        summary_pairs = "; ".join(f"{u}: {opt}" for u, opt in distinct_options)
        potential_conflicts.append(f"Competing proposals across contributors ({summary_pairs})")

    # 2. Surface cross-contributor constraint pairs with overlapping domain terms & polarity.
    users_list = list(constraints_by_user.keys())
    for idx, user_a in enumerate(users_list):
        for user_b in users_list[idx + 1 :]:
            for ca in constraints_by_user[user_a]:
                words_a = _extract_topic_words(ca)
                neg_a = bool(_NEGATION_RE.search(ca))
                for cb in constraints_by_user[user_b]:
                    if _normalize_clause(ca) == _normalize_clause(cb):
                        continue
                    words_b = _extract_topic_words(cb)
                    overlap = words_a & words_b
                    if len(overlap) >= 2 or (overlap and neg_a != bool(_NEGATION_RE.search(cb))):
                        potential_conflicts.append(
                            f"Constraint tension ({user_a} vs {user_b}): '{ca}' <-> '{cb}'"
                        )

    # 3. Surface any escalated disputes.
    disputed = [c for c in critiques if c.status == CritiqueStatus.DISPUTED_NEEDS_HUMAN]
    for crit in disputed:
        potential_conflicts.append(
            f"Escalated critique {crit.critique_id} on {crit.artifact_id} "
            f"by {crit.author_user}: {crit.summary}"
        )

    # Remove resolved open questions based on recorded human decisions.
    resolved_keys = {_normalize_clause(q) for d in decisions for q in d.resolved_questions}
    remaining_questions = [q for q in all_questions if _normalize_clause(q) not in resolved_keys]

    return ConflictDiff(
        goal_id=goal.goal_id,
        goal_title=goal.title,
        goal_status=goal.status,
        goal_revision=goal.revision,
        participants=participants,
        shared_constraints=shared_constraints,
        unique_constraints_by_user=unique_by_user,
        potential_conflicts=list(dict.fromkeys(potential_conflicts)),
        open_questions=remaining_questions,
        proposals=proposals,
        disputed_critiques=disputed,
        latest_decisions=decisions,
    )
