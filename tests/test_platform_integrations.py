"""Tests for Slack, Microsoft Teams, Discord, and GitHub PR webhook integrations."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from urllib.parse import urlencode

import httpx
import pytest
from starlette.testclient import TestClient

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.core.webhooks import dispatch_outbox_webhooks
from agentconnect.models import (
    ArtifactType,
    CallerPrincipal,
    GoalStatus,
    StructuredArtifactBody,
)
from agentconnect.server.mcp_app import create_http_app
from agentconnect.storage.sqlite_store import SQLiteStore


@pytest.mark.asyncio
async def test_slack_teams_discord_outbound_formatting(tmp_path, monkeypatch) -> None:
    cfg = Settings(
        sqlite_path=tmp_path / "notify.db",
        secret_key="notify-secret-key-32-bytes-long!!",
        dashboard_base_url="https://hub.example.internal",
        slack_webhook_url="https://hooks.slack.com/services/T00/B00/XXX",
        teams_webhook_url="https://contoso.webhook.office.com/webhookb2/abc",
        discord_webhook_url="https://discord.com/api/webhooks/123/tok",
    )
    store = SQLiteStore(cfg.sqlite_path)
    svc = AgentConnectService(store, cfg)
    atharva = CallerPrincipal(user_id="atharva", agent_id="agent-atharva")

    pf = svc.check_goals(atharva)
    pub = svc.publish_context(
        atharva,
        preflight_token=pf.preflight_token,
        artifact_type=ArtifactType.PROPOSAL,
        title="Redis prefix isolation",
        domain_tags=["redis", "billing"],
        structured_body=StructuredArtifactBody(context="Protect persistent billing locks"),
    )

    deliveries: list[tuple[str, dict[str, str], dict[str, object]]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        deliveries.append(
            (str(request.url), dict(request.headers), json.loads(request.content.decode("utf-8")))
        )
        return httpx.Response(200, text="ok")

    real_async_client = httpx.AsyncClient

    def _mock_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _mock_client)

    sent = await dispatch_outbox_webhooks(
        store,
        atharva.workspace_id,
        cfg.all_notification_urls(),
        dashboard_base_url=cfg.dashboard_base_url,
    )
    assert sent == 1
    assert len(deliveries) == 3

    by_target = {hdrs["x-agentconnect-target"]: body for _, hdrs, body in deliveries}
    assert "blocks" in by_target["slack"]
    assert pub.goal.goal_id in str(by_target["slack"]["text"])

    teams_body = by_target["teams"]
    assert teams_body["type"] == "message"
    attachments = teams_body["attachments"]
    assert isinstance(attachments, list)
    assert attachments[0]["content"]["type"] == "AdaptiveCard"  # type: ignore[index]

    discord_body = by_target["discord"]
    assert "embeds" in discord_body


def test_github_pr_merge_and_slack_slash_command_endpoints(tmp_path) -> None:
    cfg = Settings(
        sqlite_path=tmp_path / "inbound.db",
        secret_key="inbound-secret-key-32-bytes-long!",
        auth_mode="token",
        github_webhook_secret="gh_wh_secret_123",
        slack_signing_secret="slack_sign_secret_123",
    )
    app = create_http_app(cfg)

    with TestClient(app) as client:
        # 1. Invalid GitHub signature rejected with 401.
        bad_gh = client.post(
            "/api/v1/integrations/github/webhook",
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=deadbeef"},
            json={"action": "opened"},
        )
        assert bad_gh.status_code == 401

        # 2. Signed PR opened -> automatically seeds Goal Board.
        pr_open_body = json.dumps(
            {
                "action": "opened",
                "repository": {"full_name": "pubmatic/ad-cache"},
                "sender": {"login": "atharva"},
                "pull_request": {
                    "number": 108,
                    "title": "Prefix billing keys before switching Redis eviction",
                    "body": "Prevents billing lock loss under volatile-lfu.",
                    "html_url": "https://github.com/pubmatic/ad-cache/pull/108",
                    "labels": [{"name": "redis"}, {"name": "billing"}],
                },
            }
        ).encode("utf-8")
        sig_open = (
            "sha256="
            + hmac.new(
                cfg.github_webhook_secret.encode("utf-8"), pr_open_body, hashlib.sha256
            ).hexdigest()
        )
        res_open = client.post(
            "/api/v1/integrations/github/webhook",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": sig_open,
                "Content-Type": "application/json",
            },
            content=pr_open_body,
        )
        assert res_open.status_code == 200
        open_data = res_open.json()
        assert open_data["status"] == "seeded"
        goal_id = open_data["goals"][0]

        # 3. Signed Slack `/agentconnect diff GOAL-XXX` returns Block Kit response.
        ts = str(int(time.time()))
        slack_form = urlencode({"user_name": "pruthviraj", "text": f"diff {goal_id}"}).encode(
            "utf-8"
        )
        slack_sig = (
            "v0="
            + hmac.new(
                cfg.slack_signing_secret.encode("utf-8"),
                f"v0:{ts}:".encode() + slack_form,
                hashlib.sha256,
            ).hexdigest()
        )
        res_slack = client.post(
            "/api/v1/integrations/slack/command",
            headers={
                "X-Slack-Request-Timestamp": ts,
                "X-Slack-Signature": slack_sig,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content=slack_form,
        )
        assert res_slack.status_code == 200
        assert goal_id in res_slack.json()["text"]

        # Bad Slack signature rejected with 401.
        bad_slack = client.post(
            "/api/v1/integrations/slack/command",
            headers={
                "X-Slack-Request-Timestamp": ts,
                "X-Slack-Signature": "v0=invalid",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content=slack_form,
        )
        assert bad_slack.status_code == 401

        # 4. Signed PR merge closes Ghost Goal automatically as CONVERGED.
        pr_merge_body = json.dumps(
            {
                "action": "closed",
                "repository": {"full_name": "pubmatic/ad-cache"},
                "sender": {"login": "atharva"},
                "pull_request": {
                    "number": 108,
                    "merged": True,
                    "title": f"Prefix billing keys ({goal_id})",
                    "body": "Merged after team sign-off.",
                    "html_url": "https://github.com/pubmatic/ad-cache/pull/108",
                },
            }
        ).encode("utf-8")
        sig_merge = (
            "sha256="
            + hmac.new(
                cfg.github_webhook_secret.encode("utf-8"), pr_merge_body, hashlib.sha256
            ).hexdigest()
        )
        res_merge = client.post(
            "/api/v1/integrations/github/webhook",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": sig_merge,
                "Content-Type": "application/json",
            },
            content=pr_merge_body,
        )
        assert res_merge.status_code == 200
        merge_data = res_merge.json()
        assert merge_data["new_status"] == GoalStatus.CONVERGED.value
        assert goal_id in merge_data["goals"]
