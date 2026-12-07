"""Seed the Goal Board from local Markdown ADR/RFC files or GitHub PRs/Issues."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import httpx

from agentconnect.core.service import AgentConnectService
from agentconnect.models import (
    ArtifactType,
    CallerPrincipal,
    PublishResult,
    StructuredArtifactBody,
    VisibilityScope,
)

_HEADING_RE = re.compile(r"^#\s+(.+)$", re.MULTILINE)


def seed_from_markdown_dir(
    service: AgentConnectService,
    principal: CallerPrincipal,
    directory: str | Path,
    *,
    tags: list[str] | None = None,
    visibility: VisibilityScope = VisibilityScope.TEAM_PUBLIC,
) -> list[PublishResult]:
    """Import local markdown ADR/RFC documents as seeded Goal Board items."""
    root = Path(directory)
    if not root.exists():
        raise FileNotFoundError(f"Seeder directory does not exist: {root}")

    preflight = service.check_goals(principal, query="seed", tags=tags)
    existing_refs = {
        g.external_ref
        for g in service.store.list_active_goals(principal.workspace_id)
        if g.external_ref
    }
    results: list[PublishResult] = []
    for path in sorted(root.glob("*.md")):
        ext_ref = f"adr://{path.name}"
        if ext_ref in existing_refs:
            continue
        raw = path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw:
            continue
        match = _HEADING_RE.search(raw)
        title = match.group(1).strip()[:200] if match else path.stem.replace("-", " ").title()
        summary = " ".join(line.strip() for line in raw.splitlines() if not line.startswith("#"))[
            :320
        ]
        if not summary:
            summary = title

        res = service.publish_context(
            principal,
            preflight_token=preflight.preflight_token,
            artifact_type=ArtifactType.PROBLEM_SPEC,
            title=title,
            summary=summary,
            domain_tags=tags or ["architecture", "adr"],
            visibility=visibility,
            external_ref=ext_ref,
            structured_body=StructuredArtifactBody(
                context=raw[:1400],
                constraints=[f"Seeded from local ADR {path.name}"],
                evidence_refs=[str(path.name)],
            ),
        )
        results.append(res)
    return results


def seed_from_github_items(
    service: AgentConnectService,
    principal: CallerPrincipal,
    repo: str,
    items: list[dict[str, Any]],
    *,
    visibility: VisibilityScope = VisibilityScope.TEAM_PUBLIC,
) -> list[PublishResult]:
    """Import GitHub PR/issue dicts into Goal Board without duplicating existing refs."""
    preflight = service.check_goals(principal, query=repo)
    existing_refs = {
        g.external_ref
        for g in service.store.list_active_goals(principal.workspace_id)
        if g.external_ref
    }
    results: list[PublishResult] = []
    for item in items:
        number = item.get("number")
        html_url = item.get("html_url") or f"github://{repo}#{number}"
        if html_url in existing_refs:
            continue
        title = str(item.get("title") or f"{repo} #{number}")[:200]
        body_text = str(item.get("body") or title).strip()[:1400] or title
        labels = [
            str(lbl.get("name", "")).strip()
            for lbl in (item.get("labels") or [])
            if isinstance(lbl, dict) and lbl.get("name")
        ]
        tags = labels[:4] or ["github", repo.split("/")[-1]]
        is_pr = "pull_request" in item
        res = service.publish_context(
            principal,
            preflight_token=preflight.preflight_token,
            artifact_type=ArtifactType.PROPOSAL if is_pr else ArtifactType.PROBLEM_SPEC,
            title=title,
            summary=f"[{'PR' if is_pr else 'Issue'} #{number}] {title}"[:480],
            domain_tags=tags,
            visibility=visibility,
            external_ref=html_url,
            structured_body=StructuredArtifactBody(
                context=body_text,
                constraints=[f"Tracked in {repo}#{number}"],
                evidence_refs=[html_url],
            ),
        )
        results.append(res)
    return results


def fetch_and_seed_github_repo(
    service: AgentConnectService,
    principal: CallerPrincipal,
    repo: str,
    *,
    github_token: str | None = None,
    limit: int = 10,
) -> list[PublishResult]:
    """Fetch open issues/PRs from GitHub REST API and seed the Goal Board."""
    headers = {"Accept": "application/vnd.github+json"}
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"
    url = f"https://api.github.com/repos/{repo}/issues"
    with httpx.Client(timeout=10.0) as client:
        resp = client.get(url, params={"state": "open", "per_page": limit}, headers=headers)
        resp.raise_for_status()
        items = resp.json()
    return seed_from_github_items(service, principal, repo, items)
