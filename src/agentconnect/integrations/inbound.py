"""Inbound platform receivers: GitHub PR/Issue webhooks and Slack slash commands."""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from typing import Any
from urllib.parse import parse_qs

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.models import CallerPrincipal, GoalStatus
from agentconnect.security.auth import AuthenticationError
from agentconnect.seeders.importer import seed_from_github_items

_GOAL_ID_RE = re.compile(r"\bGOAL-[A-F0-9]{8}\b", re.IGNORECASE)


def verify_github_signature(body: bytes, signature_header: str | None, secret: str) -> None:
    """Validate GitHub X-Hub-Signature-256 header when webhook secret is configured."""
    if not secret:
        return
    if not signature_header or not signature_header.startswith("sha256="):
        raise AuthenticationError("Missing or malformed X-Hub-Signature-256 header")
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_header.strip()):
        raise AuthenticationError("Invalid GitHub webhook signature")


def verify_slack_signature(
    body: bytes,
    timestamp_header: str | None,
    signature_header: str | None,
    signing_secret: str,
    *,
    now: int | None = None,
) -> None:
    """Validate Slack v0 request signature and reject stale (>5 min) replays."""
    if not signing_secret:
        return
    if not timestamp_header or not signature_header:
        raise AuthenticationError("Missing Slack signature or timestamp headers")
    try:
        ts = int(timestamp_header)
    except ValueError as exc:
        raise AuthenticationError("Invalid Slack timestamp header") from exc

    current_ts = int(time.time()) if now is None else now
    if abs(current_ts - ts) > 300:
        raise AuthenticationError("Slack request timestamp outside replay window")

    basestring = f"v0:{ts}:".encode() + body
    expected = (
        "v0=" + hmac.new(signing_secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    )
    if not hmac.compare_digest(expected, signature_header.strip()):
        raise AuthenticationError("Invalid Slack request signature")


def handle_github_webhook(
    service: AgentConnectService,
    settings: Settings,
    *,
    event_name: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Process GitHub PR/Issue events to auto-seed new work and auto-close Ghost Goals."""
    action = str(payload.get("action") or "")
    repo = str((payload.get("repository") or {}).get("full_name") or "github/repo")
    sender = str((payload.get("sender") or {}).get("login") or "github-bot")

    item: dict[str, Any] | None = None
    is_pr = event_name == "pull_request"
    if is_pr and isinstance(payload.get("pull_request"), dict):
        pr = dict(payload["pull_request"])
        pr.setdefault("pull_request", {"url": pr.get("url", "")})
        item = pr
    elif event_name == "issues" and isinstance(payload.get("issue"), dict):
        item = dict(payload["issue"])

    if not item:
        return {"status": "ignored", "reason": f"Unhandled GitHub event '{event_name}'"}

    principal = CallerPrincipal(
        user_id=f"github:{sender}",
        agent_id="github-webhook",
        workspace_id=settings.workspace_id,
        scopes=["agent:read", "agent:write", "human:confirm", "ci:verify"],
        auth_method="github_webhook",
    )

    if action in {"opened", "reopened"}:
        seeded = seed_from_github_items(service, principal, repo, [item])
        return {"status": "seeded", "goals": [r.goal.goal_id for r in seeded]}

    if action != "closed":
        return {"status": "ignored", "reason": f"Unhandled action '{action}'"}

    html_url = str(item.get("html_url") or "")
    text_blob = f"{item.get('title') or ''} {item.get('body') or ''}"
    referenced_ids = {m.upper() for m in _GOAL_ID_RE.findall(text_blob)}

    matched_goals = [
        g
        for g in service.store.list_active_goals(settings.workspace_id)
        if (html_url and g.external_ref == html_url) or g.goal_id.upper() in referenced_ids
    ]

    merged = bool(is_pr and item.get("merged"))
    target_status = GoalStatus.CONVERGED if merged else GoalStatus.CLOSED
    updated_ids: list[str] = []

    for goal in matched_goals:
        dec = service.record_human_decision(
            principal,
            goal_id=goal.goal_id,
            decision_summary=(
                f"{'Merged PR' if merged else 'Closed item'} {repo}#{item.get('number')}: "
                f"{item.get('title', '')}"
            )[:550],
            rationale=(
                f"Automatically transitioned to {target_status.value} by GitHub webhook "
                f"({html_url or repo})."
            ),
            accepted_constraints=[f"Resolved via {html_url}"] if merged and html_url else [],
            new_goal_status=target_status,
        )
        updated_ids.append(dec.goal_id)

    return {"status": "updated", "new_status": target_status.value, "goals": updated_ids}


def handle_slack_command(
    service: AgentConnectService,
    settings: Settings,
    *,
    raw_form_body: bytes,
) -> dict[str, Any]:
    """Handle Slack slash commands (/agentconnect list|diff|help)."""
    parsed = parse_qs(raw_form_body.decode("utf-8", errors="replace"))
    user_name = (parsed.get("user_name") or ["slack-user"])[0]
    raw_text = (parsed.get("text") or [""])[0].strip()
    tokens = raw_text.split()
    sub = tokens[0].lower() if tokens else "list"

    principal = CallerPrincipal(
        user_id=user_name,
        agent_id=f"slack-{user_name}",
        workspace_id=settings.workspace_id,
        scopes=["agent:read"],
        auth_method="slack_command",
    )

    if sub == "diff" and len(tokens) >= 2:
        goal_id = tokens[1].upper()
        diff = service.compare_goal(principal, goal_id)
        conflicts = "\n".join(f"• {c}" for c in diff.potential_conflicts) or "None"
        opinions = (
            "\n".join(
                f"• *{p.author_user}*: {p.human_opinion}" for p in diff.proposals if p.human_opinion
            )
            or "None"
        )
        decisions = (
            "\n".join(
                f"• *{d.decided_by}* (rev {d.goal_revision}): {d.decision_summary}"
                for d in diff.latest_decisions
            )
            or "None yet"
        )
        return {
            "response_type": "ephemeral",
            "text": f"Diff for {diff.goal_id}: {diff.goal_title}",
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"{diff.goal_id}: {diff.goal_title}"[:150],
                    },
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*Status:* {diff.goal_status} (rev {diff.goal_revision})\n"
                            f"*Conflicts:*\n{conflicts}\n"
                            f"*Human Opinions:*\n{opinions}\n"
                            f"*Human Decisions:*\n{decisions}"
                        ),
                    },
                },
            ],
        }

    if sub == "help":
        return {
            "response_type": "ephemeral",
            "text": "Usage: `/agentconnect list [query]` or `/agentconnect diff GOAL-XXXXXXXX`",
        }

    query = (
        " ".join(tokens[1:])
        if sub == "list" and len(tokens) > 1
        else (raw_text if sub not in {"list", "help"} and raw_text else None)
    )
    res = service.check_goals(principal, query=query, include_stale=True, limit=5)
    if not res.goals:
        return {"response_type": "ephemeral", "text": "No matching visible goals found."}

    lines = [
        f"• *{g.goal_id}* [{g.status}] `{g.title}` (owner: {g.owner_user}, rev {g.revision})"
        for g in res.goals
    ]
    return {
        "response_type": "ephemeral",
        "text": "\n".join(lines),
    }
