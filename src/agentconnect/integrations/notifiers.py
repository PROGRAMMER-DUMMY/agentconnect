"""Platform-specific outbound notification formatters (Slack, Teams, Discord, generic)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Literal

from agentconnect.models import OutboxEvent

TargetKind = Literal["slack", "teams", "discord", "generic"]

_EVENT_TITLES: dict[str, str] = {
    "GOAL_CREATED": "New Goal Registered",
    "ARTIFACT_PUBLISHED": "New Team Context / Proposal Published",
    "CRITIQUE_POSTED": "Peer Critique Posted",
    "DISPUTED_NEEDS_HUMAN": "Escalation: Human Review Needed",
    "ARTIFACT_CONFIRMED": "Artifact Verification Updated",
    "DECISION_RECORDED": "Human Decision Synced",
    "CLARIFICATION_REQUESTED": "Clarification Consent Requested",
    "CLARIFICATION_RESOLVED": "Clarification Request Resolved",
}

_EVENT_COLORS: dict[str, tuple[str, int]] = {
    "DISPUTED_NEEDS_HUMAN": ("attention", 0xEF4444),
    "DECISION_RECORDED": ("good", 0x22C55E),
    "ARTIFACT_CONFIRMED": ("good", 0x22C55E),
    "CLARIFICATION_REQUESTED": ("warning", 0xF59E0B),
}


@dataclass(frozen=True)
class EventView:
    """Normalized presentation fields shared across Slack, Teams, and Discord."""

    headline: str
    summary: str
    dashboard_url: str
    accent_style: str
    embed_color: int
    details: dict[str, str]


def detect_target_kind(url: str, hint: str = "auto") -> TargetKind:
    """Resolve webhook target format from explicit hint or destination URL."""
    if hint in ("slack", "teams", "discord", "generic"):
        return hint  # type: ignore[return-value]
    lower = url.lower()
    if "hooks.slack.com" in lower:
        return "slack"
    if "webhook.office.com" in lower or "logic.azure.com" in lower or "powerplatform.com" in lower:
        return "teams"
    if "discord.com/api/webhooks" in lower or "discordapp.com/api/webhooks" in lower:
        return "discord"
    return "generic"


def _describe_event(event: OutboxEvent, dashboard_base_url: str) -> EventView:
    label = _EVENT_TITLES.get(event.event_type, event.event_type)
    headline = f"[AgentConnect] {label}: {event.goal_id}"
    payload = event.payload or {}
    parts: list[str] = []
    if payload.get("title"):
        parts.append(str(payload["title"]))
    if payload.get("summary"):
        parts.append(str(payload["summary"]))
    if payload.get("question"):
        parts.append(f"Question: {payload['question']}")
    if payload.get("verification_state"):
        parts.append(f"State: {payload['verification_state']}")
    if payload.get("type"):
        parts.append(f"Artifact type: {payload['type']}")
    summary = " | ".join(parts) if parts else f"Event {event.event_type} by {event.actor_user}"

    accent, color = _EVENT_COLORS.get(event.event_type, ("accent", 0x38BDF8))
    base = dashboard_base_url.rstrip("/")
    details = {
        "Goal": event.goal_id,
        "Event": event.event_type,
        "Actor": event.actor_user,
        "Workspace": event.workspace_id,
    }
    if event.target_users:
        details["Notify"] = ", ".join(event.target_users)
    return EventView(
        headline=headline,
        summary=summary,
        dashboard_url=f"{base}/?goal={event.goal_id}",
        accent_style=accent,
        embed_color=color,
        details=details,
    )


def format_slack_payload(event: OutboxEvent, dashboard_base_url: str) -> dict[str, Any]:
    """Build a Slack Block Kit Incoming Webhook payload."""
    view = _describe_event(event, dashboard_base_url)
    fields = [{"type": "mrkdwn", "text": f"*{k}:*\n{v}"} for k, v in view.details.items()]
    return {
        "text": f"{view.headline} — {view.summary}",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": view.headline[:150]},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": view.summary},
            },
            {
                "type": "section",
                "fields": fields[:10],
            },
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"<{view.dashboard_url}|Open AgentConnect Control Plane>",
                    }
                ],
            },
        ],
    }


def format_teams_payload(event: OutboxEvent, dashboard_base_url: str) -> dict[str, Any]:
    """Build a Microsoft Teams Adaptive Card webhook payload."""
    view = _describe_event(event, dashboard_base_url)
    facts = [{"title": k, "value": v} for k, v in view.details.items()]
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "color": view.accent_style,
                            "text": view.headline,
                            "wrap": True,
                        },
                        {
                            "type": "TextBlock",
                            "text": view.summary,
                            "wrap": True,
                        },
                        {
                            "type": "FactSet",
                            "facts": facts,
                        },
                    ],
                    "actions": [
                        {
                            "type": "Action.OpenUrl",
                            "title": "Open Control Plane",
                            "url": view.dashboard_url,
                        }
                    ],
                },
            }
        ],
    }


def format_discord_payload(event: OutboxEvent, dashboard_base_url: str) -> dict[str, Any]:
    """Build a Discord Incoming Webhook embed payload."""
    view = _describe_event(event, dashboard_base_url)
    return {
        "content": view.headline,
        "embeds": [
            {
                "title": view.headline,
                "description": view.summary,
                "url": view.dashboard_url,
                "color": view.embed_color,
                "fields": [
                    {"name": k, "value": v, "inline": True} for k, v in view.details.items()
                ],
            }
        ],
    }


def build_notification_body(
    url: str,
    event: OutboxEvent,
    *,
    kind_hint: str = "auto",
    dashboard_base_url: str = "http://127.0.0.1:8765",
) -> tuple[TargetKind, bytes]:
    """Serialize event bytes tailored to Slack, Teams, Discord, or generic JSON."""
    kind = detect_target_kind(url, hint=kind_hint)
    if kind == "slack":
        payload = format_slack_payload(event, dashboard_base_url)
        return kind, json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if kind == "teams":
        payload = format_teams_payload(event, dashboard_base_url)
        return kind, json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if kind == "discord":
        payload = format_discord_payload(event, dashboard_base_url)
        return kind, json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return kind, event.model_dump_json().encode("utf-8")
