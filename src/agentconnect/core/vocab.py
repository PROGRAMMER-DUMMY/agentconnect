"""Controlled vocabulary normalization and goal similarity deduplication."""

from __future__ import annotations

import re

from agentconnect.models import Goal, GoalMatchSummary

_SYNONYM_MAP: dict[str, str] = {
    "k8s": "kubernetes",
    "postgres": "postgresql",
    "pg": "postgresql",
    "auth": "authentication",
    "authn": "authentication",
    "authz": "authorization",
    "cache": "caching",
    "caches": "caching",
    "perf": "latency",
    "oom": "memory-management",
    "billing-service": "billing",
    "ad-server": "ad-serving",
}


def normalize_tag(raw: str) -> str:
    """Normalize a tag into canonical kebab-case lowercase vocabulary."""
    cleaned = re.sub(r"[^a-z0-9-]+", "-", raw.strip().lower()).strip("-")
    if not cleaned:
        return ""
    return _SYNONYM_MAP.get(cleaned, cleaned)


def normalize_tags(tags: list[str], limit: int = 5) -> list[str]:
    """Normalize and deduplicate tags while preserving order."""
    seen: list[str] = []
    for raw in tags:
        norm = normalize_tag(raw)
        if norm and norm not in seen:
            seen.append(norm)
        if len(seen) >= limit:
            break
    return seen


def _tokenize_for_similarity(text: str) -> set[str]:
    stop = {"the", "and", "for", "with", "into", "from", "that", "this", "using"}
    tokens = {t for t in re.findall(r"[a-z0-9]+", text.lower()) if len(t) > 2 and t not in stop}
    return {_SYNONYM_MAP.get(t, t) for t in tokens}


def find_similar_goals(
    *,
    title: str,
    summary: str,
    tags: list[str],
    existing_goals: list[Goal],
    threshold: float,
) -> list[GoalMatchSummary]:
    """Identify semantically overlapping goals using normalized tag + title token overlap."""
    query_core = _tokenize_for_similarity(title) | set(normalize_tags(tags, 6))
    query_all = query_core | _tokenize_for_similarity(summary)
    if not query_core:
        return []

    matches: list[tuple[float, Goal]] = []
    for goal in existing_goals:
        goal_core = _tokenize_for_similarity(goal.title) | set(normalize_tags(goal.domain_tags, 6))
        goal_all = goal_core | _tokenize_for_similarity(goal.summary)
        if not goal_core:
            continue
        core_overlap = query_core & goal_core
        if len(core_overlap) < 2:
            continue
        jaccard_all = len(query_all & goal_all) / len(query_all | goal_all)
        overlap_core = len(core_overlap) / min(len(query_core), len(goal_core))
        score = max(jaccard_all, 0.85 * overlap_core)
        if score >= threshold:
            matches.append((score, goal))

    matches.sort(key=lambda item: -item[0])
    return [
        GoalMatchSummary(
            goal_id=g.goal_id,
            title=g.title,
            owner_user=g.owner_user,
            owner_agent=g.owner_agent,
            status=g.status,
            visibility=g.visibility,
            revision=g.revision,
            domain_tags=g.domain_tags,
            summary=g.summary,
            updated_at=g.updated_at,
        )
        for _, g in matches[:3]
    ]
