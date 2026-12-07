"""Asynchronous outbox webhook dispatcher with Slack/Teams/Discord and HMAC support."""

from __future__ import annotations

import logging
from collections.abc import Iterable

import httpx

from agentconnect.integrations.notifiers import build_notification_body
from agentconnect.models import OutboxEvent
from agentconnect.security.signing import sign_webhook_payload
from agentconnect.storage.base import StorageBackend

logger = logging.getLogger(__name__)


async def dispatch_outbox_webhooks(
    store: StorageBackend,
    workspace_id: str,
    webhook_urls: Iterable[str | tuple[str, str]],
    webhook_secret: str = "",
    *,
    dashboard_base_url: str = "http://127.0.0.1:8765",
    timeout_seconds: float = 5.0,
) -> int:
    """Deliver pending outbox events to Slack, Teams, Discord, or generic webhooks."""
    targets: list[tuple[str, str]] = []
    for entry in webhook_urls:
        if isinstance(entry, tuple):
            kind_hint, url = entry
        else:
            kind_hint, url = "auto", entry
        if url.strip():
            targets.append((kind_hint, url.strip()))
    if not targets:
        return 0

    pending: list[OutboxEvent] = store.list_events(
        workspace_id=workspace_id, undelivered_only=True, limit=25
    )
    if not pending:
        return 0

    delivered_count = 0
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        for event in pending:
            all_ok = True
            last_err: str | None = None
            for kind_hint, url in targets:
                kind, body_bytes = build_notification_body(
                    url,
                    event,
                    kind_hint=kind_hint,
                    dashboard_base_url=dashboard_base_url,
                )
                headers = {
                    "Content-Type": "application/json",
                    "X-AgentConnect-Event": event.event_type,
                    "X-AgentConnect-Event-Id": event.event_id,
                    "X-AgentConnect-Target": kind,
                }
                if webhook_secret and kind == "generic":
                    headers["X-AgentConnect-Signature"] = sign_webhook_payload(
                        body_bytes, webhook_secret
                    )
                try:
                    resp = await client.post(url, content=body_bytes, headers=headers)
                    if resp.status_code >= 400:
                        all_ok = False
                        last_err = f"HTTP {resp.status_code} from {url}"
                except Exception as exc:  # noqa: BLE001
                    all_ok = False
                    last_err = str(exc)
                    logger.warning("Webhook delivery failed for %s: %s", event.event_id, exc)

            store.mark_event_delivered(event.event_id, delivered=all_ok, error=last_err)
            if all_ok:
                delivered_count += 1
    return delivered_count
