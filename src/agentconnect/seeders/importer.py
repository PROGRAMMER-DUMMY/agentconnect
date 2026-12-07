"""Seed the Goal Board from local Markdown ADR/RFC files or GitHub PRs/Issues."""

from __future__ import annotations

import logging
import re
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from agentconnect.core.service import AgentConnectService
from agentconnect.models import (
    ArtifactType,
    CallerPrincipal,
    PublishResult,
    StructuredArtifactBody,
    VisibilityScope,
    utc_now,
)
from agentconnect.security.scrubber import SecretLeakError

logger = logging.getLogger(__name__)

_HEADING_RE = re.compile(r"^#\s+(.+)$", re.MULTILINE)
_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


def _validate_github_repo(repo: str) -> str:
    cleaned = repo.strip()
    if not _GITHUB_REPO_RE.fullmatch(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid GitHub repository '{repo}'; expected 'owner/repo'")
    return cleaned


def _safe_title(raw: str, fallback: str) -> str:
    candidate = raw.strip()[:200]
    if len(candidate) >= 3:
        return candidate
    fb = fallback.strip()[:200]
    return fb if len(fb) >= 3 else f"Goal {fb}".ljust(4, "_")


def _refresh_preflight(
    service: AgentConnectService,
    principal: CallerPrincipal,
    query: str,
    current_token: str | None,
    expires_at: Any,
) -> tuple[str, Any]:
    if current_token is None or expires_at <= utc_now() + timedelta(seconds=30):
        pf = service.check_goals(principal, query=query)
        return pf.preflight_token, pf.preflight_expires_at
    return current_token, expires_at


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
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Seeder directory does not exist or is not a directory: {root}")

    pf_token: str | None = None
    pf_exp = utc_now()
    seen_refs: set[str] = set()
    results: list[PublishResult] = []

    resolved_root = root.resolve()
    for path in sorted(root.glob("*.md")):
        if not path.is_file():
            continue
        if not path.resolve().is_relative_to(resolved_root):
            logger.warning("Skipping ADR symlink escaping root: %s", path)
            continue
        ext_ref = f"adr://{path.name}"
        if ext_ref in seen_refs:
            continue
        if service.store.get_goal_by_external_ref(principal.workspace_id, ext_ref):
            seen_refs.add(ext_ref)
            continue

        raw = path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw:
            continue
        match = _HEADING_RE.search(raw)
        raw_title = match.group(1) if match else path.stem.replace("-", " ").title()
        title = _safe_title(raw_title, f"ADR {path.stem}")
        summary = " ".join(
            line.strip() for line in raw.splitlines() if not line.startswith("#")
        ).strip()[:320]
        if len(summary) < 3:
            summary = title

        pf_token, pf_exp = _refresh_preflight(service, principal, "seed", pf_token, pf_exp)
        try:
            res = service.publish_context(
                principal,
                preflight_token=pf_token,
                artifact_type=ArtifactType.PROBLEM_SPEC,
                title=title,
                summary=summary,
                domain_tags=tags or ["architecture", "adr"],
                visibility=visibility,
                external_ref=ext_ref,
                structured_body=StructuredArtifactBody(
                    context=raw[:1400],
                    constraints=[f"Seeded from ADR {path.name}"[:240]],
                    evidence_refs=[str(path.name)[:240]],
                ),
            )
            seen_refs.add(ext_ref)
            results.append(res)
        except (SecretLeakError, ValueError) as exc:
            logger.warning("Skipping ADR '%s' during seed: %s", path.name, exc)
    return results


def seed_from_github_items(
    service: AgentConnectService,
    principal: CallerPrincipal,
    repo: str,
    items: list[dict[str, Any]],
    *,
    visibility: VisibilityScope = VisibilityScope.TEAM_PUBLIC,
) -> list[PublishResult]:
    """Import GitHub PR/issue dicts into Goal Board idempotently."""
    safe_repo = _validate_github_repo(repo)
    pf_token: str | None = None
    pf_exp = utc_now()
    seen_refs: set[str] = set()
    results: list[PublishResult] = []

    for item in items:
        number = item.get("number")
        html_url = str(item.get("html_url") or f"github://{safe_repo}#{number}")
        if html_url in seen_refs:
            continue
        if service.store.get_goal_by_external_ref(principal.workspace_id, html_url):
            seen_refs.add(html_url)
            continue

        title = _safe_title(str(item.get("title") or ""), f"{safe_repo} #{number}")
        body_text = str(item.get("body") or title).strip()[:1400] or title
        labels = [
            str(lbl.get("name", "")).strip()
            for lbl in (item.get("labels") or [])
            if isinstance(lbl, dict) and lbl.get("name")
        ]
        tags = labels[:4] or ["github", safe_repo.split("/")[-1]]
        is_pr = "pull_request" in item
        pf_token, pf_exp = _refresh_preflight(service, principal, safe_repo, pf_token, pf_exp)

        try:
            res = service.publish_context(
                principal,
                preflight_token=pf_token,
                artifact_type=ArtifactType.PROPOSAL if is_pr else ArtifactType.PROBLEM_SPEC,
                title=title,
                summary=f"[{'PR' if is_pr else 'Issue'} #{number}] {title}"[:480],
                domain_tags=tags,
                visibility=visibility,
                external_ref=html_url,
                structured_body=StructuredArtifactBody(
                    context=body_text,
                    constraints=[f"Tracked in {safe_repo}#{number}"[:240]],
                    evidence_refs=[html_url[:240]],
                ),
            )
            seen_refs.add(html_url)
            results.append(res)
        except (SecretLeakError, ValueError) as exc:
            logger.warning("Skipping %s#%s during seed: %s", safe_repo, number, exc)
    return results


def fetch_and_seed_github_repo(
    service: AgentConnectService,
    principal: CallerPrincipal,
    repo: str,
    *,
    github_token: str | None = None,
    limit: int = 10,
) -> list[PublishResult]:
    """Fetch open issues/PRs across paginated GitHub REST responses and seed the Goal Board."""
    safe_repo = _validate_github_repo(repo)
    bounded_limit = max(1, min(limit, 100))
    headers = {"Accept": "application/vnd.github+json"}
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"

    collected: list[dict[str, Any]] = []
    next_url: str | None = f"https://api.github.com/repos/{safe_repo}/issues"
    params: dict[str, Any] | None = {"state": "open", "per_page": min(bounded_limit, 100)}

    with httpx.Client(timeout=10.0) as client:
        while next_url and len(collected) < bounded_limit:
            resp = client.get(next_url, params=params, headers=headers)
            params = None
            if resp.status_code in (403, 429):
                raise RuntimeError(
                    f"GitHub API rate limit or permission error ({resp.status_code}) "
                    f"fetching '{safe_repo}'"
                )
            resp.raise_for_status()
            page_items = resp.json()
            if not isinstance(page_items, list) or not page_items:
                break
            for item in page_items:
                if isinstance(item, dict):
                    collected.append(item)
                if len(collected) >= bounded_limit:
                    break
            link_header = resp.headers.get("Link", "")
            m = _NEXT_LINK_RE.search(link_header)
            candidate_next = m.group(1) if m else None
            if candidate_next:
                parsed_next = urlparse(candidate_next)
                if parsed_next.scheme != "https" or parsed_next.hostname != "api.github.com":
                    logger.warning("Ignoring untrusted GitHub Link next URL: %s", candidate_next)
                    candidate_next = None
            next_url = candidate_next

    return seed_from_github_items(service, principal, safe_repo, collected[:bounded_limit])
