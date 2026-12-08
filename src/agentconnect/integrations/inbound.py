"""Inbound platform receivers: GitHub PR/Issue webhooks and Slack slash/event commands."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.integrations.notifiers import escape_slack_mrkdwn
from agentconnect.models import CallerPrincipal, GoalStatus, utc_now
from agentconnect.security.auth import AuthenticationError
from agentconnect.seeders.importer import seed_from_github_items
from agentconnect.storage.base import AuthorizationError, NotFoundError

_GOAL_ID_RE = re.compile(r"\bGOAL-[A-F0-9]{8,16}\b", re.IGNORECASE)
_FIXES_GOAL_RE = re.compile(
    r"(?:fix(?:es|ed)?|close[sd]?|resolve[sd]?)\s+(GOAL-[A-F0-9]{8,16})\b",
    re.IGNORECASE,
)
_TRUSTED_AUTHOR_ASSOC = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})


def verify_github_signature(
    body: bytes,
    signature_header: str | None,
    settings: Settings,
    *,
    delivery_id: str | None = None,
    service: AgentConnectService | None = None,
) -> None:
    """Fail-closed validation for GitHub X-Hub-Signature-256 and delivery replay protection."""
    secret = settings.github_webhook_secret.strip()
    if not secret:
        if settings.auth_mode == "dev" and settings.allow_unsigned_webhooks_in_dev:
            return
        raise AuthenticationError(
            "GitHub webhook rejected: AGENTCONNECT_GITHUB_WEBHOOK_SECRET is not configured"
        )
    if not signature_header or not signature_header.startswith("sha256="):
        raise AuthenticationError("Missing or malformed X-Hub-Signature-256 header")
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_header.strip()):
        raise AuthenticationError("Invalid GitHub webhook signature")
    if service is not None:
        nonce_key = (
            delivery_id.strip()
            if delivery_id and delivery_id.strip()
            else hashlib.sha256(signature_header.strip().encode("utf-8") + b":" + body).hexdigest()
        )
        now = utc_now()
        fresh = service.store.register_replay_nonce(
            "github_delivery", nonce_key, now + timedelta(hours=24), now
        )
        if not fresh:
            raise AuthenticationError("Duplicate X-GitHub-Delivery replay rejected")


def verify_slack_signature(
    body: bytes,
    timestamp_header: str | None,
    signature_header: str | None,
    settings: Settings,
    *,
    now: int | None = None,
    service: AgentConnectService | None = None,
) -> None:
    """Fail-closed validation for Slack v0 signatures with asymmetric clock/replay guards."""
    secret = settings.slack_signing_secret.strip()
    if not secret:
        if settings.auth_mode == "dev" and settings.allow_unsigned_webhooks_in_dev:
            return
        raise AuthenticationError(
            "Slack endpoint rejected: AGENTCONNECT_SLACK_SIGNING_SECRET is not configured"
        )
    if not timestamp_header or not signature_header:
        raise AuthenticationError("Missing Slack signature or timestamp headers")
    try:
        ts = int(timestamp_header)
    except ValueError as exc:
        raise AuthenticationError("Invalid Slack timestamp header") from exc

    current_ts = int(time.time()) if now is None else now
    if current_ts - ts > 300 or ts - current_ts > 60:
        raise AuthenticationError("Slack request timestamp outside replay window")

    basestring = f"v0:{ts}:".encode() + body
    expected = "v0=" + hmac.new(secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_header.strip()):
        raise AuthenticationError("Invalid Slack request signature")

    if service is not None:
        nonce_key = hashlib.sha256(f"{ts}:{signature_header.strip()}".encode()).hexdigest()
        now_dt = utc_now()
        fresh = service.store.register_replay_nonce(
            "slack_sig", nonce_key, now_dt + timedelta(seconds=360), now_dt
        )
        if not fresh:
            raise AuthenticationError("Duplicate Slack signature replay rejected")


def parse_github_webhook_payload(raw_body: bytes, content_type: str | None) -> dict[str, Any]:
    """Parse application/json or application/x-www-form-urlencoded GitHub webhook bodies."""
    ctype = (content_type or "").lower()
    if "application/x-www-form-urlencoded" in ctype:
        form = parse_qs(raw_body.decode("utf-8", errors="replace"))
        payload_raw = (form.get("payload") or [""])[0]
        if not payload_raw:
            raise ValueError("Missing form 'payload' field in GitHub webhook")
        parsed = json.loads(payload_raw)
    else:
        parsed = json.loads(raw_body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("GitHub webhook payload must be a JSON object")
    return parsed


def handle_github_webhook(
    service: AgentConnectService,
    settings: Settings,
    *,
    event_name: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Process GitHub PR/Issue events cleanly with repo allowlists and strict CI scopes."""
    action = str(payload.get("action") or "")
    repo = str((payload.get("repository") or {}).get("full_name") or "").strip()
    if not repo:
        raise ValueError("GitHub webhook missing repository.full_name")

    allowed_repos = settings.parsed_github_allowed_repos()
    if allowed_repos and repo.lower() not in allowed_repos:
        raise AuthorizationError(f"Repository '{repo}' is not in AGENTCONNECT_GITHUB_ALLOWED_REPOS")

    sender = str((payload.get("sender") or {}).get("login") or "github-bot")[:48]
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

    # Never assign human:confirm to external GitHub webhooks; restrict strictly to ci:verify.
    principal = CallerPrincipal(
        user_id=f"github:{sender}",
        agent_id="github-webhook",
        workspace_id=settings.workspace_id,
        scopes=["agent:read", "agent:write", "ci:verify"],
        auth_method="github_webhook",
    )

    html_url = str(item.get("html_url") or "")
    fallback_ref = f"github://{repo}#{item.get('number')}"

    if action == "reopened":
        existing = (
            service.store.get_goal_by_external_ref(settings.workspace_id, html_url)
            if html_url
            else None
        ) or service.store.get_goal_by_external_ref(settings.workspace_id, fallback_ref)
        if existing and existing.status in (GoalStatus.CLOSED, GoalStatus.CONVERGED):
            reopened = service.reopen_goal(
                principal,
                goal_id=existing.goal_id,
                reason=f"Reopened via {repo}#{item.get('number')}",
            )
            return {"status": "reopened", "goals": [reopened.goal_id]}
        seeded = seed_from_github_items(service, principal, repo, [item])
        return {"status": "seeded", "goals": [r.goal.goal_id for r in seeded]}

    if action == "opened":
        seeded = seed_from_github_items(service, principal, repo, [item])
        return {"status": "seeded", "goals": [r.goal.goal_id for r in seeded]}

    if action != "closed":
        return {"status": "ignored", "reason": f"Unhandled action '{action}'"}

    merged = bool(is_pr and item.get("merged"))
    assoc = str(item.get("author_association") or "").upper()
    text_blob = f"{item.get('title') or ''} {item.get('body') or ''}"

    # Match by exact external_ref, or explicit closing keyword when merged by a repo member.
    referenced_ids: set[str] = set()
    if merged and assoc in _TRUSTED_AUTHOR_ASSOC:
        referenced_ids = {m.upper() for m in _FIXES_GOAL_RE.findall(text_blob)}

    candidates = []
    if html_url:
        g_url = service.store.get_goal_by_external_ref(settings.workspace_id, html_url)
        if g_url:
            candidates.append(g_url)
    g_fallback = service.store.get_goal_by_external_ref(settings.workspace_id, fallback_ref)
    if g_fallback and g_fallback.goal_id not in {c.goal_id for c in candidates}:
        candidates.append(g_fallback)
    for gid in referenced_ids:
        g_ref = service.store.get_goal(settings.workspace_id, gid)
        if g_ref and g_ref.goal_id not in {c.goal_id for c in candidates}:
            candidates.append(g_ref)

    updated_ids: list[str] = []
    target_status = GoalStatus.CONVERGED if merged else GoalStatus.CLOSED
    for goal in candidates:
        if not service._can_view_goal(principal, goal):
            continue
        dec = service.resolve_from_external_pr(
            principal,
            goal_id=goal.goal_id,
            merged=merged,
            pr_ref=html_url or fallback_ref,
            title=str(item.get("title") or ""),
        )
        if dec is not None:
            updated_ids.append(dec.goal_id)

    return {"status": "updated", "new_status": target_status.value, "goals": updated_ids}


def _resolve_slack_principal(
    parsed: dict[str, list[str]], settings: Settings, *, scopes: list[str]
) -> CallerPrincipal:
    team_id = (parsed.get("team_id") or [""])[0].strip()
    if settings.slack_allowed_team_id and team_id != settings.slack_allowed_team_id.strip():
        raise AuthorizationError("Slack team_id is not authorized for this workspace")

    slack_uid = (parsed.get("user_id") or [""])[0].strip()
    raw_name = (parsed.get("user_name") or [""])[0].strip()

    user_map = settings.parsed_slack_user_map()
    if user_map:
        if slack_uid not in user_map:
            raise AuthorizationError(
                f"Slack user '{slack_uid}' is not mapped in AGENTCONNECT_SLACK_USER_MAP"
            )
        mapped_user, groups = user_map[slack_uid]
        return CallerPrincipal(
            user_id=mapped_user[:64],
            agent_id=f"slack-{slack_uid or mapped_user}"[:96],
            workspace_id=settings.workspace_id,
            groups=groups,
            scopes=scopes,
            auth_method="slack_mapped",
        )

    # Without an explicit user map, bind to immutable Slack user_id (never mutable user_name).
    identity = (
        f"slack:{slack_uid}" if slack_uid else (f"slack:{raw_name}" if raw_name else "slack:anon")
    )
    return CallerPrincipal(
        user_id=identity[:64],
        agent_id=f"slack-{slack_uid or 'cli'}"[:96],
        workspace_id=settings.workspace_id,
        groups=[],
        scopes=scopes,
        auth_method="slack_command",
    )


def handle_slack_command(
    service: AgentConnectService,
    settings: Settings,
    *,
    raw_form_body: bytes,
) -> dict[str, Any]:
    """Handle Slack slash commands (/agentconnect list|diff|recap|help) returning ephemeral UI."""
    # Also support Slack Events API JSON url_verification challenges seamlessly.
    stripped = raw_form_body.lstrip()
    if stripped.startswith(b"{"):
        event_json = json.loads(raw_form_body.decode("utf-8"))
        if isinstance(event_json, dict) and event_json.get("type") == "url_verification":
            return {"challenge": str(event_json.get("challenge") or "")}

    parsed = parse_qs(raw_form_body.decode("utf-8", errors="replace"))
    raw_text = (parsed.get("text") or [""])[0].strip()
    tokens = raw_text.split()
    sub = tokens[0].lower() if tokens else "list"

    try:
        if sub == "help" or (sub == "diff" and len(tokens) < 2):
            return {
                "response_type": "ephemeral",
                "text": (
                    "Usage: `/agentconnect list [query]`, "
                    "`/agentconnect diff GOAL-XXXXXXXX`, or "
                    "`/agentconnect recap GOAL-XXXXXXXX <notes>`"
                ),
            }

        if sub == "recap":
            if len(tokens) < 3:
                return {
                    "response_type": "ephemeral",
                    "text": "Usage: `/agentconnect recap GOAL-XXXXXXXX <agreed summary>`",
                }
            goal_id = tokens[1].upper()
            notes = " ".join(tokens[2:]).strip()
            principal = _resolve_slack_principal(
                parsed, settings, scopes=["agent:read", "agent:write"]
            )
            draft = service.propose_decision(
                principal,
                goal_id=goal_id,
                decision_summary=notes[:580],
                rationale=f"Recapped in Slack by {principal.user_id}",
            )
            confirm_url = f"{settings.effective_dashboard_base_url()}/?goal={goal_id}"
            return {
                "response_type": "ephemeral",
                "text": (
                    f"Saved *PENDING_HUMAN* decision draft `{draft.decision_id}` for `{goal_id}`.\n"
                    f"Confirm in one click: <{confirm_url}|Open Control Plane>"
                ),
            }

        principal = _resolve_slack_principal(parsed, settings, scopes=["agent:read"])

        if sub == "diff":
            goal_id = tokens[1].upper()
            diff = service.compare_goal(principal, goal_id)
            conflicts = (
                "\n".join(f"• {escape_slack_mrkdwn(c)}" for c in diff.potential_conflicts) or "None"
            )
            opinion_lines = [
                f"• *{escape_slack_mrkdwn(o.user_id)}*: {escape_slack_mrkdwn(o.opinion)}"
                for o in diff.human_opinions
            ] + [
                f"• *{escape_slack_mrkdwn(p.author_user)}*: "
                f"{escape_slack_mrkdwn(p.human_opinion or '')}"
                for p in diff.proposals
                if p.human_opinion
            ]
            opinions = "\n".join(opinion_lines) or "None"
            decisions = (
                "\n".join(
                    f"• *{escape_slack_mrkdwn(d.decided_by)}* (rev {d.goal_revision}): "
                    f"{escape_slack_mrkdwn(d.decision_summary)}"
                    for d in diff.latest_decisions
                )
                or "None yet"
            )
            section_text = (
                f"*Status:* {diff.goal_status} (rev {diff.goal_revision})\n"
                f"*Conflicts:*\n{conflicts}\n"
                f"*Human Opinions:*\n{opinions}\n"
                f"*Human Decisions:*\n{decisions}"
            )[:2900]
            return {
                "response_type": "ephemeral",
                "text": f"Diff for {diff.goal_id}: {escape_slack_mrkdwn(diff.goal_title)}",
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
                        "text": {"type": "mrkdwn", "text": section_text},
                    },
                ],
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
            f"• *{g.goal_id}* [{g.status}] `{escape_slack_mrkdwn(g.title)}` "
            f"(owner: {escape_slack_mrkdwn(g.owner_user)}, rev {g.revision})"
            for g in res.goals
        ]
        return {"response_type": "ephemeral", "text": "\n".join(lines)[:2900]}

    except (NotFoundError, AuthorizationError, ValueError) as exc:
        # Slack requires HTTP 200 JSON responses to display user-friendly ephemeral errors.
        return {
            "response_type": "ephemeral",
            "text": f"AgentConnect error: {escape_slack_mrkdwn(str(exc))}",
        }


def verify_zoom_signature(
    body: bytes,
    timestamp_header: str | None,
    signature_header: str | None,
    settings: Settings,
    *,
    now: int | None = None,
    service: AgentConnectService | None = None,
) -> None:
    """Fail-closed validation for Zoom Webhook v0 HMAC-SHA256 signatures and replay window."""
    secret = settings.zoom_webhook_secret.strip()
    if not secret:
        if settings.auth_mode == "dev" and settings.allow_unsigned_webhooks_in_dev:
            return
        raise AuthenticationError(
            "Zoom webhook rejected: AGENTCONNECT_ZOOM_WEBHOOK_SECRET is not configured"
        )
    if not timestamp_header or not signature_header:
        raise AuthenticationError("Missing x-zm-request-timestamp or x-zm-signature header")
    try:
        ts = int(timestamp_header)
    except ValueError as exc:
        raise AuthenticationError("Invalid x-zm-request-timestamp header") from exc

    current_ts = int(time.time()) if now is None else now
    if current_ts - ts > 300 or ts - current_ts > 60:
        raise AuthenticationError("Stale or future Zoom webhook timestamp rejected")

    message = f"v0:{timestamp_header.strip()}:".encode() + body
    expected = "v0=" + hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_header.strip()):
        raise AuthenticationError("Invalid Zoom webhook signature")

    if service is not None:
        nonce_key = hashlib.sha256(
            signature_header.strip().encode("utf-8") + b":" + body
        ).hexdigest()
        now_dt = utc_now()
        fresh = service.store.register_replay_nonce(
            "zoom_webhook", nonce_key, now_dt + timedelta(minutes=10), now_dt
        )
        if not fresh:
            raise AuthenticationError("Duplicate Zoom webhook replay rejected")


def handle_zoom_webhook(
    service: AgentConnectService,
    settings: Settings,
    *,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Handle Zoom CRC endpoint.url_validation and recording.transcript_completed events."""
    event_name = str(payload.get("event") or "")
    inner = payload.get("payload") or {}
    if event_name == "endpoint.url_validation":
        plain_token = str(inner.get("plainToken") or "")
        if not plain_token:
            raise ValueError("Missing plainToken in Zoom endpoint.url_validation payload")
        secret = settings.zoom_webhook_secret.strip()
        if not secret:
            raise AuthenticationError("AGENTCONNECT_ZOOM_WEBHOOK_SECRET is required")
        encrypted = hmac.new(
            secret.encode("utf-8"), plain_token.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        return {"plainToken": plain_token, "encryptedToken": encrypted}

    if event_name != "recording.transcript_completed":
        return {"status": "ignored", "event": event_name}

    meeting_obj = inner.get("object") or {}
    meeting_id = str(meeting_obj.get("uuid") or meeting_obj.get("id") or "zoom-call")
    topic = str(meeting_obj.get("topic") or f"Zoom Call {meeting_id}")
    transcript_text = str(
        inner.get("transcript_text") or meeting_obj.get("transcript_text") or ""
    ).strip()
    if not transcript_text:
        return {"status": "accepted", "event": event_name, "meeting_id": meeting_id}

    goal_id_match = _GOAL_ID_RE.search(topic)
    target_goal_id = goal_id_match.group(0).upper() if goal_id_match else None
    principal = CallerPrincipal(
        user_id="zoom-webhook",
        agent_id="zoom-transcript-webhook",
        workspace_id=settings.workspace_id,
        scopes=["agent:read", "agent:write"],
        auth_method="zoom_webhook",
    )
    ingested = service.ingest_call_transcript(
        principal,
        transcript_text=transcript_text,
        goal_id=target_goal_id,
        title=topic,
        external_ref=f"zoom://{meeting_id}",
    )
    return {"status": "staged", **ingested}


def verify_teams_transcript_secret(
    client_state: str | None,
    settings: Settings,
    *,
    notification_id: str | None = None,
    service: AgentConnectService | None = None,
) -> None:
    """Fail-closed validation for Microsoft Graph Teams transcript change notifications."""
    expected = settings.teams_transcript_webhook_secret.strip()
    if not expected:
        if settings.auth_mode == "dev" and settings.allow_unsigned_webhooks_in_dev:
            return
        raise AuthenticationError(
            "Teams transcript webhook rejected: "
            "AGENTCONNECT_TEAMS_TRANSCRIPT_WEBHOOK_SECRET is not configured"
        )
    if not client_state or not hmac.compare_digest(expected, client_state.strip()):
        raise AuthenticationError("Invalid Microsoft Graph clientState")
    if service is not None and notification_id:
        now_dt = utc_now()
        fresh = service.store.register_replay_nonce(
            "teams_transcript", notification_id.strip(), now_dt + timedelta(hours=24), now_dt
        )
        if not fresh:
            raise AuthenticationError("Duplicate Teams transcript notification replay rejected")


def handle_teams_transcript_notification(
    service: AgentConnectService,
    settings: Settings,
    *,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Verify Microsoft Graph notification items and stage any attached VTT transcript."""
    items = payload.get("value")
    if not isinstance(items, list) or not items:
        raise ValueError("Teams notification payload must include non-empty 'value' list")

    staged: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        verify_teams_transcript_secret(
            item.get("clientState"),
            settings,
            notification_id=str(item.get("subscriptionId") or "")
            + f":{idx}:{item.get('resource') or ''}",
            service=service,
        )
        vtt_text = str(item.get("transcript_vtt") or "").strip()
        if not vtt_text:
            staged.append({"status": "accepted", "resource": str(item.get("resource") or "")})
            continue
        title = str(item.get("subject") or "Microsoft Teams Call Alignment")
        goal_match = _GOAL_ID_RE.search(title)
        target_goal_id = goal_match.group(0).upper() if goal_match else None
        principal = CallerPrincipal(
            user_id="teams-webhook",
            agent_id="teams-transcript-webhook",
            workspace_id=settings.workspace_id,
            scopes=["agent:read", "agent:write"],
            auth_method="teams_webhook",
        )
        res = service.ingest_call_transcript(
            principal,
            transcript_text=vtt_text,
            goal_id=target_goal_id,
            title=title,
            external_ref=f"teams://{item.get('resource') or 'call'}",
        )
        staged.append({"status": "staged", **res})
    return {"notifications": len(staged), "results": staged}
