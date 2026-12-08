"""Controlled vocabulary normalization, query expansion, and goal deduplication."""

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
    "cached": "caching",
    "evict": "eviction",
    "evicting": "eviction",
    "evicted": "eviction",
    "perf": "latency",
    "oom": "memory-management",
    "billing-service": "billing",
    "ad-server": "ad-serving",
    "ad-serving": "ad-serving",
    "throttle": "rate-limiting",
    "throttling": "rate-limiting",
    "rate-limit": "rate-limiting",
    "rate-limiting": "rate-limiting",
    "ratelimit": "rate-limiting",
    "shard": "sharding",
    "sharding": "sharding",
    "partition": "sharding",
    "partitioning": "sharding",
    "retry": "retries",
    "retries": "retries",
    "retrying": "retries",
    "eventual": "eventual-consistency",
    "serializable": "strong-consistency",
    "rps": "throughput",
    "qps": "throughput",
}

_PRESERVED_SHORT_TOKENS = frozenset({"pg", "db", "s3", "v1", "v2", "v3", "ha", "ui", "ci"})
_NO_STRIP_SUFFIX = frozenset({"redis", "postgres", "https", "tls", "status", "less", "access"})
_STOP_WORDS = frozenset({"the", "and", "for", "with", "into", "from", "that", "this", "using"})


def _stem_token(tok: str) -> str:
    if tok in _SYNONYM_MAP:
        return _SYNONYM_MAP[tok]
    if tok in _PRESERVED_SHORT_TOKENS or tok in _NO_STRIP_SUFFIX:
        return tok
    if len(tok) > 5 and tok.endswith("ies"):
        cand = tok[:-3] + "y"
        return _SYNONYM_MAP.get(cand, cand)
    if len(tok) > 6 and tok.endswith("ing"):
        cand = tok[:-3]
        return _SYNONYM_MAP.get(cand, cand)
    if len(tok) > 4 and tok.endswith("s") and not tok.endswith("ss"):
        cand = tok[:-1]
        return _SYNONYM_MAP.get(cand, cand)
    return tok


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
    lowered = text.lower()
    # Map compound hyphenated synonyms before splitting on punctuation.
    compound_hits: set[str] = set()
    for compound, canonical in _SYNONYM_MAP.items():
        if "-" in compound and compound in lowered:
            compound_hits.add(canonical)

    raw_tokens = re.findall(r"[a-z0-9]+", lowered)
    tokens: set[str] = set(compound_hits)
    for tok in raw_tokens:
        if tok in _STOP_WORDS:
            continue
        mapped = _stem_token(tok)
        if len(mapped) > 2 or tok in _PRESERVED_SHORT_TOKENS:
            tokens.add(mapped)
    return tokens


def expand_query_terms(query: str | None) -> str | None:
    """Expand search query terms with canonical vocabulary synonyms for FTS recall."""
    if not query or not query.strip():
        return None
    raw_words = re.findall(r"[A-Za-z0-9_-]+", query.strip())
    expanded: list[str] = []
    seen: set[str] = set()
    for word in raw_words[:12]:
        low = word.lower()
        for candidate in (low, _SYNONYM_MAP.get(low, ""), _stem_token(low)):
            if candidate and candidate not in seen:
                seen.add(candidate)
                expanded.append(candidate)
    return " ".join(expanded) if expanded else query.strip()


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
