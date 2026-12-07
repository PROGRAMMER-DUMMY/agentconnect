"""Tests for cold-start seeders (ADRs + GitHub PRs) and HMAC-signed webhooks."""

from __future__ import annotations

import httpx
import pytest

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.core.webhooks import dispatch_outbox_webhooks
from agentconnect.models import ArtifactType, CallerPrincipal, StructuredArtifactBody
from agentconnect.security.signing import sign_webhook_payload
from agentconnect.seeders.importer import seed_from_github_items, seed_from_markdown_dir
from agentconnect.storage.sqlite_store import SQLiteStore


def test_seeders_are_idempotent(tmp_path) -> None:
    cfg = Settings(
        sqlite_path=tmp_path / "seed.db",
        secret_key="seeder-test-secret-32-bytes-long!",
    )
    svc = AgentConnectService(SQLiteStore(cfg.sqlite_path), cfg)
    seeder = CallerPrincipal(user_id="seeder", agent_id="seeder-bot")

    adr_dir = tmp_path / "adr"
    adr_dir.mkdir()
    (adr_dir / "001-auth.md").write_text(
        "# OAuth 2.1 Resource Server\n\nValidate aud and iss.", encoding="utf-8"
    )

    first = seed_from_markdown_dir(svc, seeder, adr_dir)
    second = seed_from_markdown_dir(svc, seeder, adr_dir)
    assert len(first) == 1
    assert len(second) == 0

    gh_items = [
        {
            "number": 42,
            "title": "Isolate billing keys in Redis",
            "body": "Proposal to prefix billing keys",
            "html_url": "https://github.com/org/repo/pull/42",
            "pull_request": {"url": "https://api.github.com/repos/org/repo/pulls/42"},
            "labels": [{"name": "redis"}, {"name": "billing"}],
        }
    ]
    gh1 = seed_from_github_items(svc, seeder, "org/repo", gh_items)
    gh2 = seed_from_github_items(svc, seeder, "org/repo", gh_items)
    assert len(gh1) == 1
    assert gh1[0].artifact.type == ArtifactType.PROPOSAL
    assert len(gh2) == 0


@pytest.mark.asyncio
async def test_webhook_outbox_delivery_and_hmac_signature(tmp_path, monkeypatch) -> None:
    cfg = Settings(
        sqlite_path=tmp_path / "hooks.db",
        secret_key="webhook-test-secret-32-bytes-long",
        webhook_secret="whsec_test_123",
    )
    store = SQLiteStore(cfg.sqlite_path)
    svc = AgentConnectService(store, cfg)
    atharva = CallerPrincipal(user_id="atharva", agent_id="a1")

    pf = svc.check_goals(atharva)
    svc.publish_context(
        atharva,
        preflight_token=pf.preflight_token,
        artifact_type=ArtifactType.PROBLEM_SPEC,
        title="Webhook test goal",
        domain_tags=["webhooks"],
        structured_body=StructuredArtifactBody(context="Emit event"),
    )

    captured: list[tuple[dict[str, str], bytes]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        captured.append((dict(request.headers), request.content))
        return httpx.Response(200, json={"ok": True})

    real_async_client = httpx.AsyncClient

    def _mock_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _mock_client)

    sent = await dispatch_outbox_webhooks(
        store,
        atharva.workspace_id,
        ["https://hooks.example.test/agentconnect"],
        cfg.webhook_secret,
    )
    assert sent == 1
    assert len(captured) == 1
    hdrs, raw_body = captured[0]
    expected_sig = sign_webhook_payload(raw_body, "whsec_test_123")
    assert hdrs["x-agentconnect-signature"] == expected_sig
    assert store.list_events(atharva.workspace_id, undelivered_only=True) == []
