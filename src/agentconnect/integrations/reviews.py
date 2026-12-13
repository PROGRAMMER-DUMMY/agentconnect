from __future__ import annotations

import hmac
import json
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from functools import partial
from typing import Any
from urllib.parse import parse_qs

import anyio
import httpx
from pydantic import BaseModel, Field

from agentconnect.config import ReviewConnector
from agentconnect.core.service import AgentConnectService
from agentconnect.integrations.inbound import verify_slack_signature
from agentconnect.models import CallerPrincipal, DecisionStatus, GrantStatus, OutboxEvent, utc_now
from agentconnect.security.auth import AuthenticationError
from agentconnect.security.signing import (
    canonical_digest,
    sign_webhook_payload,
    validate_webhook_url,
)
from agentconnect.storage.base import AuthorizationError


@dataclass(frozen=True)
class Review:
    connector: ReviewConnector
    name: str
    principal: CallerPrincipal
    recipient: str
    reference: str
    message: str
    expires_at: str
    actions: tuple[str, str]


class ReviewResponse(BaseModel, extra="forbid"):
    reference: str = Field(pattern=r"^(GRT|DEC)-[A-F0-9]{10}\.[a-f0-9]{64}$")
    responder: str = Field(min_length=1, max_length=256)
    action: str
    reply: str | None = Field(default=None, max_length=1500)


def pending_review(service: AgentConnectService, item_id: str) -> Review | None:
    cfg = service.settings
    workspace = cfg.workspace_id
    if item_id.startswith("GRT-"):
        grant = service.store.get_grant(workspace, item_id)
        if not grant or grant.status != GrantStatus.PENDING_CONSENT:
            return None
        goal = service.store.get_goal(workspace, grant.goal_id)
        reviewer = grant.granter_user
        expiry = grant.expires_at
        actions = ("reply", "decline")
        text = (
            f"{grant.requester_user} asks via {grant.requester_agent}\n{grant.question}\n\n"
            f"Why they need it\n{grant.reason}\n\n"
            "Your reply will be available to the requester once."
        )
    elif item_id.startswith("DEC-"):
        draft = service.store.get_decision(workspace, item_id)
        if not draft or draft.status != DecisionStatus.PENDING_HUMAN:
            return None
        goal = service.store.get_goal(workspace, draft.goal_id)
        if not goal:
            return None
        reviewer = goal.owner_user
        expiry = draft.created_at + timedelta(hours=24)
        actions = ("approve", "reject")
        text = (
            f"Decision proposed by {draft.decided_by} via {draft.proposed_by_agent}\n"
            f"{draft.decision_summary}\n\nRationale\n{draft.rationale}"
        )
        for label, lines in (
            ("Accepted constraints", draft.accepted_constraints),
            ("Rejected options", draft.rejected_options),
            ("Resolved questions", [f"{q} — {a}" for q, a in draft.resolved_questions.items()]),
        ):
            if lines:
                text += "\n\n" + label + "\n" + "\n".join(lines)
    else:
        return None
    if not goal or expiry <= utc_now():
        return None
    for name, connector in cfg.review_connectors.items():
        recipient = connector.users.get(reviewer)
        if not recipient or not (
            connector.clarifications if actions[0] == "reply" else connector.decisions
        ):
            continue
        principal = CallerPrincipal(
            workspace_id=workspace,
            user_id=reviewer,
            scopes=["human:confirm"],
            agent_id=f"review-{name}",
            auth_method=connector.kind,
        )
        if connector.kind == "slack":
            mapping = cfg.parsed_slack_user_map().get(recipient)
            if mapping:
                principal.groups = mapping[1]
        if not service._can_view_goal(principal, goal):
            return None
        message = f"{goal.title}\n\n{text}"
        expires_at = expiry.isoformat()
        # Bind the action to the exact content, destination and owner shown to the reviewer.
        digest = canonical_digest(
            [
                "review-v1",
                workspace,
                name,
                connector.kind,
                reviewer,
                recipient,
                item_id,
                goal.goal_id,
                message,
                expires_at,
            ]
        )
        mac = hmac.digest(cfg.secret_key.encode(), digest.encode(), "sha256").hex()
        return Review(
            connector, name, principal, recipient, f"{item_id}.{mac}", message, expires_at, actions
        )
    return None


def teams_card(review: Review) -> dict[str, Any]:
    body: list[dict[str, Any]] = [
        {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": review.message}]}
    ]
    if "reply" in review.actions:
        body.append(
            {
                "type": "Input.Text",
                "id": "reply",
                "isMultiline": True,
                "label": "One-time reply",
                "maxLength": 1500,
            }
        )
    return {
        "type": "AdaptiveCard",
        "version": "1.3",
        "body": body,
        "actions": [
            {"type": "Action.Submit", "title": action.title(), "data": {"action": action}}
            for action in review.actions
        ],
    }


def _plain(text: str) -> dict[str, str]:
    return {"type": "plain_text", "text": text}


def slack_dm(review: Review) -> dict[str, Any]:
    blocks: list[dict[str, Any]] = [
        {"type": "section", "text": _plain(review.message[i : i + 2900])}
        for i in range(0, len(review.message), 2900)
    ]
    buttons = []
    for action in review.actions:
        button: dict[str, Any] = {
            "type": "button",
            "action_id": action,
            "text": _plain(action.title()),
            "value": review.reference,
        }
        if action != "reply":
            button["confirm"] = {
                "title": _plain("Confirm your choice"),
                "text": _plain(f"{action.title()} this review request?"),
                "confirm": _plain(action.title()),
                "deny": _plain("Cancel"),
            }
        buttons.append(button)
    blocks.append({"type": "actions", "elements": buttons})
    return {"channel": review.recipient, "text": "AgentConnect review requested", "blocks": blocks}


async def _slack_call(
    client: httpx.AsyncClient, connector: ReviewConnector, method: str, payload: dict[str, Any]
) -> None:
    response = await client.post(
        "https://slack.com/api/" + method,
        json=payload,
        headers={"Authorization": "Bearer " + connector.secret.get_secret_value()},
    )
    if response.status_code != 200 or response.json().get("ok") is not True:
        raise httpx.HTTPError("Slack API rejected the review")


async def deliver_review(
    client: httpx.AsyncClient, service: AgentConnectService, event: OutboxEvent
) -> None:
    field = {"CLARIFICATION_REQUESTED": "grant_id", "DECISION_PROPOSED": "decision_id"}.get(
        event.event_type
    )
    if not field:
        return
    review = await anyio.to_thread.run_sync(pending_review, service, event.payload[field])
    if not review:
        return
    key = f"review:{review.name}"
    if await anyio.to_thread.run_sync(service.store.is_target_delivered, event.event_id, key):
        return
    connector = review.connector
    if connector.kind == "slack":
        await _slack_call(client, connector, "chat.postMessage", slack_dm(review))
    else:
        url = await anyio.to_thread.run_sync(
            partial(
                validate_webhook_url,
                connector.url.get_secret_value(),
                allow_private=service.settings.allow_private_webhooks,
            )
        )
        payload: dict[str, Any] = {
            "event_id": event.event_id,
            "event_type": event.event_type,
            "recipient": review.recipient,
            "message": review.message,
            "reference": review.reference,
            "actions": review.actions,
            "expires_at": review.expires_at,
        }
        if connector.kind == "teams":
            payload["card"] = teams_card(review)
        body = json.dumps(payload, ensure_ascii=False).encode()
        ts = int(time.time())
        headers = {
            "Content-Type": "application/json",
            "X-AgentConnect-Event-Id": event.event_id,
            "X-AgentConnect-Timestamp": str(ts),
            "X-AgentConnect-Signature": sign_webhook_payload(
                body, connector.secret.get_secret_value(), timestamp=ts
            ),
        }
        if connector.kind == "teams":
            # The flow can check a fixed trigger credential without exposing its callback key.
            headers["X-AgentConnect-Trigger"] = hmac.digest(
                connector.secret.get_secret_value().encode(), b"teams-trigger-v1", "sha256"
            ).hex()
        result = await client.post(url, headers=headers, content=body)
        if not result.is_success:
            raise RuntimeError("Review connector rejected delivery")
    await anyio.to_thread.run_sync(
        service.store.mark_target_delivered, event.event_id, key, utc_now()
    )


def _slack_response(raw: bytes, team_id: str) -> tuple[ReviewResponse, str | None]:
    data = json.loads(parse_qs(raw.decode())["payload"][0])
    if data["team"]["id"] != team_id:
        raise AuthorizationError("Slack team mismatch")
    user = data["user"]["id"]
    if data["type"] == "block_actions":
        (action,) = data["actions"]
        trigger = data["trigger_id"] if action["action_id"] == "reply" else None
        return ReviewResponse(
            reference=action["value"], responder=user, action=action["action_id"]
        ), trigger
    if data["type"] == "view_submission" and data["view"]["callback_id"] == "review_reply":
        view = data["view"]
        answer = view["state"]["values"]["answer"]["reply"]["value"]
        return ReviewResponse(
            reference=view["private_metadata"], responder=user, action="reply", reply=answer
        ), None
    raise ValueError("Unknown Slack interaction")


def _resolve(service: AgentConnectService, review: Review, response: ReviewResponse) -> str:
    item_id = review.reference.split(".")[0]
    action = response.action
    if action in ("reply", "decline"):
        return service.resolve_clarification_grant(
            review.principal,
            grant_id=item_id,
            approve=action == "reply",
            response_extract=response.reply if action == "reply" else None,
        ).status.value
    return service.confirm_decision(
        review.principal,
        decision_id=item_id,
        approve=action == "approve",
    ).status.value


async def handle_review(
    service: AgentConnectService, name: str, headers: Mapping[str, str], raw: bytes
) -> dict[str, Any]:
    cfg = service.settings
    connector = cfg.review_connectors.get(name)
    if not connector:
        raise AuthenticationError("Unknown review connector")
    slack = connector.kind == "slack"
    if slack:
        await anyio.to_thread.run_sync(
            partial(
                verify_slack_signature,
                raw,
                headers.get("x-slack-request-timestamp"),
                headers.get("x-slack-signature"),
                cfg,
                service=service,
            )
        )
    elif not hmac.compare_digest(
        headers.get("x-agentconnect-key", "").encode(), connector.secret.get_secret_value().encode()
    ):
        raise AuthenticationError("Invalid review credential")
    trigger = None
    try:
        if slack:
            response, trigger = _slack_response(raw, cfg.slack_allowed_team_id)
        else:
            response = ReviewResponse.model_validate_json(raw)
    except (ValueError, TypeError, KeyError, IndexError) as exc:
        raise ValueError("Invalid review response") from exc
    review = await anyio.to_thread.run_sync(
        pending_review, service, response.reference.split(".")[0]
    )
    if (
        not review
        or name != review.name
        or not hmac.compare_digest(review.reference, response.reference)
    ):
        raise AuthorizationError("Review is invalid, expired or already resolved")
    responder, recipient = response.responder, review.recipient
    if connector.kind == "teams":
        responder, recipient = responder.casefold(), recipient.casefold()
    if responder != recipient or response.action not in review.actions:
        raise AuthorizationError("Review recipient or action mismatch")
    if trigger is not None:
        modal = {
            "type": "modal",
            "callback_id": "review_reply",
            "private_metadata": review.reference,
            "title": _plain("Reply once"),
            "submit": _plain("Send"),
            "close": _plain("Cancel"),
            "blocks": [
                {"type": "section", "text": _plain(review.message)},
                {
                    "type": "input",
                    "block_id": "answer",
                    "label": _plain("Your reply"),
                    "element": {
                        "type": "plain_text_input",
                        "action_id": "reply",
                        "multiline": True,
                        "max_length": 1500,
                    },
                },
            ],
        }
        async with httpx.AsyncClient(timeout=2.0) as client:
            await _slack_call(
                client, connector, "views.open", {"trigger_id": trigger, "view": modal}
            )
        return {}
    try:
        status = await anyio.to_thread.run_sync(_resolve, service, review, response)
    except ValueError:
        if slack and response.action == "reply":
            return {
                "response_action": "errors",
                "errors": {"answer": "Check your reply for sensitive data or an expired request."},
            }
        raise
    return {} if slack else {"status": status}
