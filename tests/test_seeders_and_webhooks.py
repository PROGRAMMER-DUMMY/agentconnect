"""Comprehensive unit tests for ADR/GitHub seeders and outbox webhook delivery."""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.core.webhooks import dispatch_outbox_webhooks
from agentconnect.models import (
    ArtifactType,
    CallerPrincipal,
    GoalStatus,
    OutboxStatus,
    StructuredArtifactBody,
    VisibilityScope,
    utc_now,
)
from agentconnect.security.signing import (
    UnsafeWebhookURLError,
    sign_webhook_payload,
    validate_webhook_url,
)
from agentconnect.seeders.importer import (
    fetch_and_seed_github_repo,
    seed_from_github_items,
    seed_from_markdown_dir,
)
from agentconnect.storage.sqlite_store import SQLiteStore


def _make_admin_principal(workspace_id: str = "acme") -> CallerPrincipal:
    return CallerPrincipal(
        user_id="shubham",
        agent_id="seed-bot",
        workspace_id=workspace_id,
        scopes=["agent:read", "agent:write", "admin:seed", "human:confirm"],
    )


_ORIG_ASYNC_CLIENT = httpx.AsyncClient
_ORIG_SYNC_CLIENT = httpx.Client


def _patch_async_client(
    monkeypatch: pytest.MonkeyPatch,
    handler: Any,
) -> None:
    transport = httpx.MockTransport(handler)

    def factory(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        return _ORIG_ASYNC_CLIENT(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)


def _patch_sync_client(
    monkeypatch: pytest.MonkeyPatch,
    handler: Any,
) -> None:
    transport = httpx.MockTransport(handler)

    def factory(*args: Any, **kwargs: Any) -> httpx.Client:
        kwargs["transport"] = transport
        return _ORIG_SYNC_CLIENT(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", factory)


def test_markdown_and_github_seeders_are_idempotent_and_isolate_invalid_items(
    tmp_path: Path,
) -> None:
    """Seeders deduplicate across active/closed goals and skip isolated bad ADRs or secrets."""
    store = SQLiteStore(str(tmp_path / "seed.db"))
    try:
        svc = AgentConnectService(
            store,
            Settings(
                workspace_id="acme",
                secret_key="seed-test-secret-0123456789abcdef",
                secret_policy="reject",
            ),
        )
        admin = _make_admin_principal()

        adr_dir = tmp_path / "adrs"
        adr_dir.mkdir()
        (adr_dir / "001-rate-limit.md").write_text(
            "# Global API Rate Limit\nEnforce Redis token bucket for external routes.\n",
            encoding="utf-8",
        )
        # Short 1-char heading ("# x") should still produce a valid >=3-char title
        (adr_dir / "002-x.md").write_text("# x\nok\n", encoding="utf-8")
        # ADR containing a leaked credential must be skipped cleanly without aborting
        (adr_dir / "003-secret.md").write_text(
            "# Secret Leak ADR\nOPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234567890\n",
            encoding="utf-8",
        )
        # Directory named *.md must be ignored gracefully without raising IsADirectoryError
        (adr_dir / "ignore-dir.md").mkdir()

        first = seed_from_markdown_dir(svc, admin, adr_dir)
        assert len(first) == 2
        assert first[0].goal.external_ref == "adr://001-rate-limit.md"
        assert first[1].goal.title == "ADR 002-x"

        # Mark seeded goal CONVERGED; re-seeding must STILL skip it instead of duplicating
        svc.record_human_decision(
            admin,
            goal_id=first[0].goal.goal_id,
            decision_summary="Converged rate limit ADR",
            rationale="Validated ADR.",
            new_goal_status=GoalStatus.CONVERGED,
            expected_revision=first[0].goal.revision,
        )
        second = seed_from_markdown_dir(svc, admin, adr_dir)
        assert second == []
        assert store.get_goal_by_external_ref("acme", "adr://001-rate-limit.md") is not None

        # Invalid directory raises ValueError
        with pytest.raises(ValueError, match="does not exist or is not a directory"):
            seed_from_markdown_dir(svc, admin, tmp_path / "missing")

        gh_items = [
            {
                "number": 42,
                "title": "Enforce tenant isolation on Redis keys",
                "body": "Namespace every cache key with tenant_id",
                "html_url": "https://github.com/acme/api/pull/42",
                "pull_request": {"url": "https://api.github.com/repos/acme/api/pulls/42"},
                "labels": [{"name": "security"}, {"name": "redis"}],
            },
            {
                "number": 43,
                "title": "Leaked GitHub PR",
                "body": "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
                "html_url": "https://github.com/acme/api/issues/43",
                "labels": [],
            },
            # Duplicate html_url in same batch must be skipped cleanly
            {
                "number": 42,
                "title": "Duplicate PR",
                "body": "Dup",
                "html_url": "https://github.com/acme/api/pull/42",
                "pull_request": {},
            },
        ]
        gh_first = seed_from_github_items(svc, admin, "acme/api", gh_items)
        assert len(gh_first) == 1
        assert gh_first[0].artifact.type == ArtifactType.PROPOSAL
        assert seed_from_github_items(svc, admin, "acme/api", gh_items) == []

        with pytest.raises(ValueError, match="Invalid GitHub repository"):
            seed_from_github_items(svc, admin, "../bad/repo", [])
    finally:
        store.close()


def test_fetch_and_seed_github_repo_paginates_and_surfaces_rate_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GitHub REST fetcher follows Link next headers and raises clear RuntimeError on 429."""
    store = SQLiteStore(str(tmp_path / "gh_fetch.db"))
    try:
        svc = AgentConnectService(
            store,
            Settings(workspace_id="acme", secret_key="fetch-test-secret-0123456789abcdef"),
        )
        admin = _make_admin_principal()
        calls: list[str] = []

        def page_handler(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            if "page=2" not in str(request.url):
                return httpx.Response(
                    200,
                    json=[
                        {
                            "number": 1,
                            "title": "Page 1 Issue",
                            "html_url": "https://github.com/acme/core/issues/1",
                        }
                    ],
                    headers={
                        "Link": '<https://api.github.com/repos/acme/core/issues?page=2>; rel="next"'
                    },
                )
            return httpx.Response(
                200,
                json=[
                    {
                        "number": 2,
                        "title": "Page 2 PR",
                        "html_url": "https://github.com/acme/core/pull/2",
                        "pull_request": {},
                    }
                ],
                headers={"Link": '<https://evil.example/steal-token>; rel="next"'},
            )

        _patch_sync_client(monkeypatch, page_handler)
        seeded = fetch_and_seed_github_repo(
            svc, admin, "acme/core", github_token="ghp_test", limit=5
        )
        assert len(seeded) == 2
        assert len(calls) == 2
        assert not any("evil.example" in u for u in calls)

        def rate_limit_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(429, json={"message": "API rate limit exceeded"})

        _patch_sync_client(monkeypatch, rate_limit_handler)
        with pytest.raises(RuntimeError, match="rate limit or permission error \\(429\\)"):
            fetch_and_seed_github_repo(svc, admin, "acme/core", limit=2)
    finally:
        store.close()


def test_webhook_ssrf_validation_and_signed_outbox_delivery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify outbox SSRF checks, signed HMAC headers, suppression, and partial retries."""
    # SSRF validation checks
    with pytest.raises(UnsafeWebhookURLError):
        validate_webhook_url("http://hooks.example.com/hook", allow_private=False)
    with pytest.raises(UnsafeWebhookURLError):
        validate_webhook_url("https://169.254.169.254/latest/meta-data", allow_private=False)
    with pytest.raises(UnsafeWebhookURLError):
        validate_webhook_url("https://127.0.0.1/hook", allow_private=False)
    assert validate_webhook_url("http://127.0.0.1:9999/hook", allow_private=True).startswith(
        "http://127.0.0.1"
    )

    store = SQLiteStore(str(tmp_path / "webhooks.db"))
    try:
        svc = AgentConnectService(
            store,
            Settings(workspace_id="acme", secret_key="wh-test-secret-0123456789abcdef01"),
        )
        alice = CallerPrincipal(
            user_id="alice",
            agent_id="codex",
            workspace_id="acme",
            scopes=["agent:read", "agent:write"],
        )
        bob = CallerPrincipal(
            user_id="bob",
            agent_id="claude",
            workspace_id="acme",
            scopes=["agent:read", "agent:write"],
        )
        pf = svc.check_goals(alice, query="checkout")

        # Public goal + Private goal + Clarification event
        pub = svc.publish_context(
            alice,
            preflight_token=pf.preflight_token,
            artifact_type=ArtifactType.PROBLEM_SPEC,
            title="Public Checkout Rate Limit",
            summary="Protect checkout API with Redis bucket.",
            domain_tags=["checkout", "redis"],
            visibility=VisibilityScope.TEAM_PUBLIC,
            structured_body=StructuredArtifactBody(context="Needs coordination."),
        )
        svc.publish_context(
            alice,
            preflight_token=pf.preflight_token,
            artifact_type=ArtifactType.PROBLEM_SPEC,
            title="Private Security Note",
            summary="Private note not for Slack/webhooks.",
            domain_tags=["security"],
            visibility=VisibilityScope.PRIVATE_ONLY,
            structured_body=StructuredArtifactBody(context="Private only."),
        )
        svc.request_clarification(
            bob,
            goal_id=pub.goal.goal_id,
            artifact_id=pub.artifact.artifact_id,
            question="Confirm token bucket burst ceiling?",
            reason="Need rate limit upper bound for payment worker.",
        )

        # Mock transport: target-a succeeds immediately; target-b fails once then succeeds
        deliveries: list[tuple[str, dict[str, str], bytes]] = []
        target_b_calls = 0

        def mock_handler(request: httpx.Request) -> httpx.Response:
            nonlocal target_b_calls
            url = str(request.url)
            deliveries.append(
                (url, {k.lower(): v for k, v in request.headers.items()}, request.content)
            )
            if "target-b" in url:
                target_b_calls += 1
                if target_b_calls == 1:
                    return httpx.Response(500, text="temporary upstream 500")
            return httpx.Response(200, json={"ok": True})

        _patch_async_client(monkeypatch, mock_handler)

        urls = [
            "https://hooks.example.test/target-a?secret_param=do_not_leak",
            "https://hooks.example.test/target-b",
        ]

        # Attempt 1: private/clarification auto-complete as DELIVERED; public retries target-b
        count1 = asyncio.run(
            dispatch_outbox_webhooks(
                store,
                "acme",
                urls,
                "whsec_test_123",
                allow_private_webhooks=True,
                max_attempts=3,
                worker_id="w-1",
            )
        )
        # 2 non-public events suppressed as DELIVERED; public event still PENDING
        assert count1 == 2
        posted_titles = [
            json.loads(body.decode("utf-8"))["payload"].get("title", "")
            for _, _, body in deliveries
        ]
        assert all("Private Security Note" not in t for t in posted_titles)
        assert len([u for u, _, _ in deliveries if "target-a" in u]) == 1

        # Verify HMAC signature on generic webhook delivery
        url0, hdrs0, raw0 = deliveries[0]
        assert "target-a" in url0
        ts0 = int(hdrs0["x-agentconnect-timestamp"])
        assert hdrs0["x-agentconnect-signature"] == sign_webhook_payload(
            raw0, "whsec_test_123", timestamp=ts0
        )

        # Ensure public event row is PENDING with backoff and sanitized error (no query params!)
        pending_rows = store.list_events("acme", undelivered_only=True)
        pub_events = [
            e
            for e in pending_rows
            if e.goal_id == pub.goal.goal_id and e.webhook_status == OutboxStatus.PENDING
        ]
        assert len(pub_events) == 1
        assert "secret_param" not in (pub_events[0].last_error or "")
        assert "HTTP 500" in (pub_events[0].last_error or "")

        # Fast-forward next_attempt_at so worker retries immediately without sleeping
        with store._write_tx() as conn:  # noqa: SLF001
            conn.execute(
                "UPDATE outbox_events SET next_attempt_at = ? WHERE event_id = ?",
                ((utc_now() - timedelta(seconds=5)).isoformat(), pub_events[0].event_id),
            )

        # Attempt 2: target-a must NOT be re-delivered (idempotency per target); target-b succeeds!
        deliveries.clear()
        count2 = asyncio.run(
            dispatch_outbox_webhooks(
                store,
                "acme",
                urls,
                "whsec_test_123",
                allow_private_webhooks=True,
                max_attempts=3,
                worker_id="w-1",
            )
        )
        assert count2 == 1
        assert [u for u, _, _ in deliveries] == ["https://hooks.example.test/target-b"]

        # Attempt 3 on an always-failing event transitions to DEAD_LETTER after max_attempts=2
        pub2 = svc.publish_context(
            alice,
            preflight_token=pf.preflight_token,
            artifact_type=ArtifactType.PROPOSAL,
            title="Dead Letter Webhook Test",
            summary="Triggers persistent 502 error for dead-letter check.",
            domain_tags=["ops"],
            visibility=VisibilityScope.TEAM_PUBLIC,
            structured_body=StructuredArtifactBody(context="Dead letter test."),
        )

        def fail_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(502, text="bad gateway")

        _patch_async_client(monkeypatch, fail_handler)
        for _ in range(2):
            asyncio.run(
                dispatch_outbox_webhooks(
                    store,
                    "acme",
                    ["https://hooks.example.test/dead"],
                    "whsec_test_123",
                    allow_private_webhooks=True,
                    max_attempts=2,
                    worker_id="w-dead",
                )
            )
            with store._write_tx() as conn:  # noqa: SLF001
                conn.execute(
                    "UPDATE outbox_events SET next_attempt_at = ? "
                    "WHERE goal_id = ? AND webhook_status = 'PENDING'",
                    ((utc_now() - timedelta(seconds=5)).isoformat(), pub2.goal.goal_id),
                )

        all_events = store.list_events("acme", undelivered_only=False)
        dead_ev = [e for e in all_events if e.goal_id == pub2.goal.goal_id][0]
        assert dead_ev.webhook_status == OutboxStatus.DEAD_LETTER
        assert dead_ev.delivery_attempts == 2
        assert store.get_goal("acme", pub2.goal.goal_id).status == GoalStatus.ACTIVE
    finally:
        store.close()
