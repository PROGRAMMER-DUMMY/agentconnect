"""Asynchronous outbox webhook worker with leases, backoff, SSRF checks, and visibility."""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import Iterable
from datetime import timedelta
from functools import partial

import anyio
import httpx

from agentconnect.core.service import AgentConnectService
from agentconnect.integrations.notifiers import build_notification_body
from agentconnect.integrations.reviews import deliver_review
from agentconnect.models import OutboxEvent, OutboxStatus, VisibilityScope, utc_now
from agentconnect.security.signing import (
    UnsafeWebhookURLError,
    sign_webhook_payload,
    validate_webhook_url,
)
from agentconnect.storage.base import StorageBackend

logger = logging.getLogger(__name__)

_NON_PUBLIC_CHANNEL_EVENTS = frozenset({"CLARIFICATION_REQUESTED", "CLARIFICATION_RESOLVED"})


async def dispatch_outbox_webhooks(
    store: StorageBackend,
    workspace_id: str,
    webhook_urls: Iterable[str | tuple[str, str]],
    webhook_secret: str = "",
    *,
    dashboard_base_url: str = "http://127.0.0.1:8765",
    timeout_seconds: float = 5.0,
    allow_private_webhooks: bool = False,
    max_attempts: int = 5,
    worker_id: str | None = None,
    review_service: AgentConnectService | None = None,
) -> int:
    """Claim and deliver pending outbox events cleanly without blocking or leaking private data."""
    targets: list[tuple[str, str]] = []
    for entry in webhook_urls:
        kind_hint, raw_url = entry if isinstance(entry, tuple) else ("auto", entry)
        url = raw_url.strip()
        if not url:
            continue
        try:
            validated = await anyio.to_thread.run_sync(
                partial(validate_webhook_url, url, allow_private=allow_private_webhooks)
            )
            targets.append((kind_hint, validated))
        except UnsafeWebhookURLError as exc:
            logger.warning("Skipping unsafe outbound webhook URL: %s", exc)
    if not targets and not review_service:
        return 0

    wid = worker_id or f"worker-{uuid.uuid4().hex[:8]}"
    now = utc_now()
    pending: list[OutboxEvent] = await anyio.to_thread.run_sync(
        lambda: store.claim_pending_events(
            workspace_id=workspace_id, worker_id=wid, now=now, lease_seconds=30, limit=25
        )
    )
    if not pending:
        return 0

    goal_map = await anyio.to_thread.run_sync(
        store.get_goals_by_ids, workspace_id, [e.goal_id for e in pending]
    )
    delivered_count = 0

    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        for event in pending:
            parent_goal = goal_map.get(event.goal_id)
            all_ok = True
            last_err: str | None = None
            if review_service and parent_goal:
                try:
                    await deliver_review(client, review_service, event)
                except Exception as exc:
                    all_ok = False
                    last_err = f"{type(exc).__name__} delivering private review"
                    logger.warning("Event %s: %s", event.event_id, last_err)
            public = (
                event.event_type not in _NON_PUBLIC_CHANNEL_EVENTS
                and parent_goal is not None
                and parent_goal.visibility == VisibilityScope.TEAM_PUBLIC
            )
            for kind_hint, url in targets if public else ():
                already_done = await anyio.to_thread.run_sync(
                    store.is_target_delivered, event.event_id, url
                )
                if already_done:
                    continue

                kind, body_bytes = build_notification_body(
                    url,
                    event,
                    kind_hint=kind_hint,
                    dashboard_base_url=dashboard_base_url,
                )
                ts_now = int(time.time())
                headers = {
                    "Content-Type": "application/json",
                    "X-AgentConnect-Event": event.event_type,
                    "X-AgentConnect-Event-Id": event.event_id,
                    "X-AgentConnect-Target": kind,
                    "X-AgentConnect-Timestamp": str(ts_now),
                }
                if webhook_secret and kind == "generic":
                    headers["X-AgentConnect-Signature"] = sign_webhook_payload(
                        body_bytes, webhook_secret, timestamp=ts_now
                    )
                try:
                    resp = await client.post(url, content=body_bytes, headers=headers)
                    if resp.status_code >= 400:
                        all_ok = False
                        last_err = f"HTTP {resp.status_code} from {kind} webhook"
                        logger.warning(
                            "Webhook delivery HTTP %s for event %s (%s): %s",
                            resp.status_code,
                            event.event_id,
                            kind,
                            resp.text[:240],
                        )
                    else:
                        await anyio.to_thread.run_sync(
                            store.mark_target_delivered, event.event_id, url, utc_now()
                        )
                except Exception as exc:  # noqa: BLE001
                    all_ok = False
                    # Never persist full URLs containing webhook bearer tokens into last_error.
                    last_err = f"{type(exc).__name__} delivering {kind} webhook"
                    logger.warning(
                        "Webhook delivery exception for %s (%s): %s",
                        event.event_id,
                        kind,
                        type(exc).__name__,
                    )

            if all_ok:
                await anyio.to_thread.run_sync(
                    partial(
                        store.record_webhook_delivery_attempt,
                        event.event_id,
                        wid,
                        OutboxStatus.DELIVERED,
                        None,
                        error=None,
                    )
                )
                delivered_count += 1
            else:
                next_attempt_num = event.delivery_attempts + 1
                if next_attempt_num >= max_attempts:
                    await anyio.to_thread.run_sync(
                        partial(
                            store.record_webhook_delivery_attempt,
                            event.event_id,
                            wid,
                            OutboxStatus.DEAD_LETTER,
                            None,
                            error=last_err,
                        )
                    )
                else:
                    delay_secs = min(300, 2**next_attempt_num)
                    await anyio.to_thread.run_sync(
                        partial(
                            store.record_webhook_delivery_attempt,
                            event.event_id,
                            wid,
                            OutboxStatus.PENDING,
                            utc_now() + timedelta(seconds=delay_secs),
                            error=last_err,
                        )
                    )
    return delivered_count


async def run_outbox_worker(
    store: StorageBackend,
    *,
    workspace_id: str,
    webhook_urls: Iterable[str | tuple[str, str]],
    webhook_secret: str,
    dashboard_base_url: str,
    allow_private_webhooks: bool,
    max_attempts: int,
    interval_seconds: float,
    stop_event: asyncio.Event,
    review_service: AgentConnectService | None = None,
) -> None:
    """Periodic background loop dispatching webhooks, decaying stale TTLs, and purging retention."""
    worker_id = f"bg-{uuid.uuid4().hex[:8]}"
    targets = list(webhook_urls)
    last_decay_at = time.monotonic() - 60.0
    last_purge_at = time.monotonic() - 3600.0
    while not stop_event.is_set():
        try:
            now = utc_now()
            if time.monotonic() - last_decay_at >= 60.0:
                await anyio.to_thread.run_sync(store.decay_stale_goals, workspace_id, now)
                last_decay_at = time.monotonic()
            if time.monotonic() - last_purge_at >= 3600.0:
                should_purge = await anyio.to_thread.run_sync(
                    store.register_replay_nonce,
                    "worker_maint",
                    f"{workspace_id}:purge_hourly",
                    now + timedelta(minutes=55),
                    now,
                )
                if should_purge:
                    await anyio.to_thread.run_sync(store.purge_retention, now)
                last_purge_at = time.monotonic()
            if targets or review_service:
                await dispatch_outbox_webhooks(
                    store,
                    workspace_id,
                    targets,
                    webhook_secret,
                    dashboard_base_url=dashboard_base_url,
                    allow_private_webhooks=allow_private_webhooks,
                    max_attempts=max_attempts,
                    worker_id=worker_id,
                    review_service=review_service,
                )
        except Exception:  # noqa: BLE001
            logger.exception("Background outbox/TTL worker iteration failed")
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=max(0.25, interval_seconds))
        except TimeoutError:
            continue
