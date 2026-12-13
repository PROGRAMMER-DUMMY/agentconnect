"""Semantic Constraint, Assumption, Opinion, and Proposal Diff Engine."""

from __future__ import annotations

import re

from agentconnect.core.vocab import _SYNONYM_MAP
from agentconnect.models import (
    Artifact,
    ArtifactType,
    ConflictDiff,
    CritiqueEntry,
    CritiqueStatus,
    DecisionStatus,
    Goal,
    GoalStatus,
    HumanDecision,
    HumanOpinion,
    ProposalSummary,
)

# Exclude 'zero' so phrases like 'zero downtime' are not inverted vs 'minimize downtime'.
_NEGATION_RE = re.compile(
    r"\b(no|not|never|must not|cannot|can't|avoid|disable|forbid|prohibit|without)\b",
    re.I,
)
_METRIC_OPERATORS = {
    "under": "<",
    "below": "<",
    "above": ">",
    "over": ">",
    "max": "<=",
    "min": ">=",
}
_METRIC_RE = re.compile(
    r"\b([a-z][a-z0-9_-]{1,20})(?![a-z0-9_-])\s*"
    r"(<=|>=|<|>|=|:|must stay|below|under|over|above|max|min)?\s*"
    r"(\d+(?:\.\d+)?)\s*(ms|s|m|h|gb|mb|kb|qps|rps|req/s|%)?",
    re.I,
)
_ANTONYM_PAIRS: list[tuple[set[str], set[str]]] = [
    (
        {"persistent", "persist", "never-evict", "keep"},
        {"evict", "eviction", "volatile", "ttl", "expire"},
    ),
    ({"single", "shared", "monolith"}, {"split", "separate", "dedicated", "isolated"}),
    ({"sync", "synchronous", "blocking"}, {"async", "asynchronous", "non-blocking"}),
    (
        {"eventual", "eventual-consistency", "best-effort"},
        {"strong-consistency", "strict", "serializable"},
    ),
    ({"fail-closed", "reject", "deny"}, {"fail-open", "allow"}),
    ({"stateless", "ephemeral"}, {"stateful", "persistent"}),
]
_STOP_WORDS = frozenset(
    {
        "must",
        "should",
        "with",
        "that",
        "this",
        "from",
        "into",
        "under",
        "for",
        "the",
        "and",
        "all",
        "stay",
        "keep",
        "use",
    }
)


def _normalize_clause(text: str) -> str:
    cleaned = re.sub(r"[^\w\s<>=-]+", " ", text.strip().lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def _extract_topic_words(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9_-]{2,}", text.lower())
    out: set[str] = set()
    for w in words:
        candidates = [w]
        if "-" in w:
            candidates.extend(part for part in w.split("-") if len(part) >= 2)
        for cand in candidates:
            if cand in _STOP_WORDS:
                continue
            mapped = _SYNONYM_MAP.get(cand, cand)
            if len(mapped) > 2 or mapped in {"ms", "db", "s3", "v2", "gb", "mb", "io"}:
                out.add(mapped)
    return out


def _normalize_metric_unit(val: float, raw_unit: str) -> tuple[float, str]:
    u = raw_unit.lower().strip()
    if u == "s":
        return val * 1000.0, "ms"
    if u == "m":
        return val * 60_000.0, "ms"
    if u == "h":
        return val * 3_600_000.0, "ms"
    if u == "kb":
        return val / 1024.0, "mb"
    if u == "gb":
        return val * 1024.0, "mb"
    if u in {"qps", "req/s", "rps"}:
        return val, "rps"
    return val, u


def _extract_metrics(text: str) -> dict[str, tuple[str, float, str]]:
    metrics: dict[str, tuple[str, float, str]] = {}
    for match in _METRIC_RE.finditer(text):
        name, op, num_str, unit = match.groups()
        key = _SYNONYM_MAP.get(name.lower(), name.lower())
        if key in _STOP_WORDS or key in {"less", "more", "than", "with"}:
            continue
        try:
            raw_val = float(num_str)
        except ValueError:
            continue
        norm_val, norm_unit = _normalize_metric_unit(raw_val, unit or "")
        op = (op or "=").lower()
        metrics[key] = (_METRIC_OPERATORS.get(op, op), norm_val, norm_unit)
    return metrics


def _constraints_conflict(clause_a: str, clause_b: str) -> bool:
    """Return True only when two cross-author clauses show polarity, numeric, or antonym tension."""
    if _normalize_clause(clause_a) == _normalize_clause(clause_b):
        return False

    # 1. Check numeric threshold divergence on matching metric + unit.
    metrics_a = _extract_metrics(clause_a)
    metrics_b = _extract_metrics(clause_b)
    for metric_key in metrics_a.keys() & metrics_b.keys():
        op_a, val_a, unit_a = metrics_a[metric_key]
        op_b, val_b, unit_b = metrics_b[metric_key]
        if unit_a == unit_b and (val_a != val_b or op_a != op_b):
            return True

    words_a = _extract_topic_words(clause_a)
    words_b = _extract_topic_words(clause_b)
    overlap = words_a & words_b

    # 2. Check explicit antonym pairs when topics overlap.
    if overlap:
        for side_x, side_y in _ANTONYM_PAIRS:
            if ((words_a & side_x) and (words_b & side_y)) or (
                (words_a & side_y) and (words_b & side_x)
            ):
                return True

    # 3. Opposing polarity (negation mismatch) on substantial shared topic.
    neg_a = bool(_NEGATION_RE.search(clause_a))
    neg_b = bool(_NEGATION_RE.search(clause_b))
    return len(overlap) >= 2 and neg_a != neg_b


def build_conflict_diff(
    goal: Goal,
    artifacts: list[Artifact],
    critiques: list[CritiqueEntry],
    decisions: list[HumanDecision],
    opinions: list[HumanOpinion] | None = None,
) -> ConflictDiff:
    """Compare contributor artifacts, opinions, and critiques on a Goal."""
    human_opinions = opinions or []
    participants = sorted(
        {a.author_user for a in artifacts}
        | {c.author_user for c in critiques}
        | {o.user_id for o in human_opinions}
        | {goal.owner_user}
    )

    agents_by_user: dict[str, set[str]] = {}
    for art in artifacts:
        agents_by_user.setdefault(art.author_user, set()).add(art.author_agent)

    def _contributor_key(author_user: str, author_agent: str) -> str:
        # Distinguish multiple distinct AIs owned by the same user (e.g. claude-web vs gemini-web)
        # while keeping updates from the same (user, agent) pair conflict-free.
        if len(agents_by_user.get(author_user, ())) > 1:
            return f"{author_user} ({author_agent})"
        return author_user

    constraints_by_user: dict[str, list[str]] = {}
    constraints_norm_by_user: dict[str, set[str]] = {}
    assumptions_by_user: dict[str, list[str]] = {}
    clause_users: dict[str, set[str]] = {}
    clause_display: dict[str, str] = {}
    all_questions: list[str] = []
    seen_q: set[str] = set()
    proposals: list[ProposalSummary] = []
    latest_proposal_by_user: dict[str, ProposalSummary] = {}

    for art in artifacts:
        body = art.structured_body
        contributor = _contributor_key(art.author_user, art.author_agent)
        user_list = constraints_by_user.setdefault(contributor, [])
        user_norms = constraints_norm_by_user.setdefault(contributor, set())
        for c in body.constraints:
            norm = _normalize_clause(c)
            if norm and norm not in user_norms:
                user_norms.add(norm)
                user_list.append(c)
            if norm:
                clause_users.setdefault(norm, set()).add(contributor)
                clause_display.setdefault(norm, c)

        user_assumptions = assumptions_by_user.setdefault(contributor, [])
        for asm in body.assumptions:
            if asm not in user_assumptions:
                user_assumptions.append(asm)

        for q in body.open_questions:
            nq = _normalize_clause(q)
            if nq and nq not in seen_q:
                seen_q.add(nq)
                all_questions.append(q)

        summary_obj = ProposalSummary(
            artifact_id=art.artifact_id,
            type=art.type,
            author_user=art.author_user,
            author_agent=art.author_agent,
            verification_state=art.verification_state,
            confirmed_by=art.confirmed_by,
            confirmed_at=art.confirmed_at,
            origin_node=art.origin_node,
            revision=art.revision,
            context=body.context,
            proposed_option=body.proposed_option,
            human_opinion=body.human_opinion,
            constraints=body.constraints,
            assumptions=body.assumptions,
            open_questions=body.open_questions,
            evidence_refs=body.evidence_refs,
            created_at=art.created_at,
            updated_at=art.updated_at,
        )
        proposals.append(summary_obj)
        if body.proposed_option and (
            art.type == ArtifactType.PROPOSAL or contributor not in latest_proposal_by_user
        ):
            latest_proposal_by_user[contributor] = summary_obj

    shared_constraints = [
        clause_display[norm] for norm, users in clause_users.items() if len(users) > 1
    ]
    shared_norms = {_normalize_clause(s) for s in shared_constraints}
    unique_by_user = {
        user: [c for c in items if _normalize_clause(c) not in shared_norms]
        for user, items in constraints_by_user.items()
    }

    confirmed_decisions = [d for d in decisions if d.status == DecisionStatus.HUMAN_CONFIRMED]
    pending_decisions = [d for d in decisions if d.status == DecisionStatus.PENDING_HUMAN]

    potential_conflicts: list[str] = []

    # 1. Surface divergent latest proposals across distinct contributors (never self-conflicts),
    #    unless the goal has already converged via an authoritative human decision.
    if goal.status != GoalStatus.CONVERGED:
        distinct_latest = [
            (user, prop.proposed_option)
            for user, prop in sorted(latest_proposal_by_user.items())
            if prop.proposed_option and prop.proposed_option.strip()
        ]
        if len({_normalize_clause(opt) for _, opt in distinct_latest}) > 1:
            summary_pairs = "; ".join(f"{u}: {opt}" for u, opt in distinct_latest)
            potential_conflicts.append(f"Competing proposals across contributors ({summary_pairs})")

    # 2. Surface genuine cross-contributor constraint or assumption tensions.
    users_list = sorted(constraints_by_user.keys())
    for idx, user_a in enumerate(users_list):
        for user_b in users_list[idx + 1 :]:
            for ca in constraints_by_user[user_a]:
                for cb in constraints_by_user[user_b]:
                    if _constraints_conflict(ca, cb):
                        potential_conflicts.append(
                            f"Constraint tension ({user_a} vs {user_b}): '{ca}' <-> '{cb}'"
                        )

    assumption_users = sorted(assumptions_by_user.keys())
    for idx, user_a in enumerate(assumption_users):
        for user_b in assumption_users[idx + 1 :]:
            for aa in assumptions_by_user[user_a]:
                for ab in assumptions_by_user[user_b]:
                    if _constraints_conflict(aa, ab):
                        potential_conflicts.append(
                            f"Assumption tension ({user_a} vs {user_b}): '{aa}' <-> '{ab}'"
                        )

    # 3. Surface divergent human preferences and unresolved escalated critiques.
    if goal.status != GoalStatus.CONVERGED:
        pref_opinions = [
            (op.user_id, op.preferred_option.strip())
            for op in human_opinions
            if op.preferred_option and op.preferred_option.strip()
        ]
        if len({_normalize_clause(opt) for _, opt in pref_opinions}) > 1:
            pairs = "; ".join(f"{u}: {opt}" for u, opt in pref_opinions)
            potential_conflicts.append(f"Divergent human preferences ({pairs})")

    disputed = [c for c in critiques if c.status == CritiqueStatus.DISPUTED_NEEDS_HUMAN]
    for crit in disputed:
        potential_conflicts.append(
            f"Escalated critique {crit.critique_id} on {crit.artifact_id} "
            f"by {crit.author_user}: {crit.summary}"
        )

    resolved_keys = {
        _normalize_clause(q) for d in confirmed_decisions for q in d.resolved_questions
    }
    remaining_questions = [q for q in all_questions if _normalize_clause(q) not in resolved_keys]

    return ConflictDiff(
        goal_id=goal.goal_id,
        goal_title=goal.title,
        goal_status=goal.status,
        goal_revision=goal.revision,
        goal_visibility=goal.visibility,
        goal_acl_principals=list(goal.acl_principals),
        goal_owner_user=goal.owner_user,
        goal_owner_agent=goal.owner_agent,
        goal_origin_node=goal.origin_node,
        goal_external_ref=goal.external_ref,
        goal_created_at=goal.created_at,
        goal_updated_at=goal.updated_at,
        goal_ttl_expires_at=goal.ttl_expires_at,
        participants=participants,
        shared_constraints=shared_constraints,
        unique_constraints_by_user=unique_by_user,
        assumptions_by_user=assumptions_by_user,
        potential_conflicts=list(dict.fromkeys(potential_conflicts)),
        open_questions=remaining_questions,
        proposals=proposals,
        human_opinions=human_opinions,
        critiques=critiques,
        disputed_critiques=disputed,
        pending_decisions=pending_decisions,
        latest_decisions=confirmed_decisions,
    )
