from __future__ import annotations

import hmac
import json
import time
from datetime import timedelta
from urllib.parse import urlencode

import httpx
import pytest
from pydantic import ValidationError

from agentconnect.config import Settings
from agentconnect.core.webhooks import dispatch_outbox_webhooks
from agentconnect.integrations.review_client import verify_review
from agentconnect.models import (
    ArtifactType,
    CallerPrincipal,
    GrantStatus,
    StructuredArtifactBody,
    VisibilityScope,
    utc_now,
)
from agentconnect.security.signing import sign_webhook_payload
from agentconnect.server.mcp_app import create_http_app

KEY = "local-review-connector-key-for-testing"
URL = "https://workflow.example/private"
TEAMS = {"kind": "teams", "users": {"alice": "alice@example.org"}, "url": URL, "secret": KEY}
SLACK = {"kind": "slack", "users": {"alice": "U123"}, "secret": "xoxb-test-token"}
PATH = "/api/v1/integrations/reviews/"


@pytest.fixture
def outbound(monkeypatch):
    calls = []
    client = httpx.AsyncClient

    def handle(request):
        calls.append(request)
        return httpx.Response(200, json={"ok": True})

    def factory(**kwargs):
        kwargs.setdefault("transport", httpx.MockTransport(handle))
        return client(**kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    return calls


def client_for(svc):
    app = create_http_app(svc.settings, svc.store, start_background_worker=False)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://127.0.0.1")


async def deliver(svc, *public):
    return await dispatch_outbox_webhooks(
        svc.store,
        svc.settings.workspace_id,
        public,
        review_service=svc,
        allow_private_webhooks=True,
    )


def question(svc, *, restricted=False):
    alice = CallerPrincipal(user_id="alice")
    bob = CallerPrincipal(user_id="bob")
    published = svc.publish_context(
        alice,
        preflight_token=svc.check_goals(alice).preflight_token,
        artifact_type=ArtifactType.PROPOSAL,
        title="Cache policy",
        structured_body=StructuredArtifactBody(context="Cache for five minutes."),
        visibility=VisibilityScope.PROJECT_ACL if restricted else VisibilityScope.TEAM_PUBLIC,
        acl_principals=["user:bob"] if restricted else [],
    )
    args = dict(
        goal_id=published.goal.goal_id,
        artifact_id=published.artifact.artifact_id,
        question="When does checkout reserve stock?",
        reason="Assess overselling.",
    )
    return svc.request_clarification(bob, **args), bob, args


async def test_teams_one_time_reply_and_private_delivery(make_service, outbound):
    svc = make_service(review_connectors={"teams": TEAMS}, allow_private_webhooks=True)
    grant, bob, args = question(svc)
    await deliver(svc, "https://shared.example/channel")
    (req,) = [r for r in outbound if str(r.url) == URL]
    assert all(grant.question not in r.content.decode() for r in outbound if r != req)
    ts = int(req.headers["X-AgentConnect-Timestamp"])
    assert req.headers["X-AgentConnect-Signature"] == sign_webhook_payload(
        req.content, KEY, timestamp=ts
    )
    assert (
        req.headers["X-AgentConnect-Trigger"]
        == hmac.digest(KEY.encode(), b"teams-trigger-v1", "sha256").hex()
    )
    payload = json.loads(req.content)
    assert payload["recipient"] == "alice@example.org"
    assert [a["data"]["action"] for a in payload["card"]["actions"]] == ["reply", "decline"]
    assert payload["card"]["body"][-1]["id"] == "reply"
    assert KEY not in req.content.decode()
    assert "reference" not in json.dumps(payload["card"])
    endpoint = PATH + "teams"
    body = {
        "reference": payload["reference"],
        "action": "reply",
        "responder": "Alice@Example.org",
        "reply": "At checkout. Email me at private@example.org",
    }
    headers = {"X-AgentConnect-Key": KEY}
    async with client_for(svc) as http:
        assert (await http.post(endpoint, json=body)).status_code == 401
        for override in [
            {"responder": "bob@example.org"},
            {"action": "approve"},
            {"reference": grant.grant_id + "." + "0" * 64},
        ]:
            res = await http.post(endpoint, headers=headers, json={**body, **override})
            assert res.status_code == 403
            assert "private@example.org" not in res.text
        bad = await http.post(endpoint, headers=headers, json={**body, "reply": ""})
        assert bad.status_code == 400
        res = await http.post(endpoint, headers=headers, json=body)
        assert res.json() == {"status": "APPROVED"}
        assert (await http.post(endpoint, headers=headers, json=body)).status_code == 403
    assert svc.list_visible_grants(bob)[0].response_extract is None
    result = svc.request_clarification(bob, **args)
    assert result.status == GrantStatus.CONSUMED and "At checkout" in result.response_extract
    assert "private@example.org" not in result.response_extract
    assert svc.store.get_grant(bob.workspace_id, grant.grant_id).response_extract is None
    assert svc.request_clarification(bob, **args).status == GrantStatus.PENDING_CONSENT
    status = json.dumps(svc.get_integration_status(bob))
    assert KEY not in status and URL not in status and "alice@example.org" not in status


@pytest.mark.parametrize(
    "action,expected", [("approve", "HUMAN_CONFIRMED"), ("reject", "REJECTED")]
)
async def test_custom_decision_owner_review(make_service, outbound, action, expected):
    app = dict(
        TEAMS, kind="generic", decisions=True, clarifications=False, users={"alice": "owner-01"}
    )
    svc = make_service(review_connectors={"custom": app}, allow_private_webhooks=True)
    grant, bob, _ = question(svc, restricted=True)
    dec = svc.propose_decision(
        bob,
        goal_id=grant.goal_id,
        decision_summary="Cache catalogue only.",
        rationale="Stock changes frequently.",
        accepted_constraints=["Live inventory"],
    )
    await deliver(svc, "https://public.example")
    (req,) = outbound
    payload = json.loads(req.content)
    assert str(req.url) == URL and payload["actions"] == ["approve", "reject"]
    assert "Live inventory" in payload["message"] and payload["recipient"] == "owner-01"
    body = {"reference": payload["reference"], "responder": "owner-01", "action": action}
    async with client_for(svc) as http:
        res = await http.post(PATH + "custom", headers={"X-AgentConnect-Key": KEY}, json=body)
        assert res.json() == {"status": expected}
    result = svc.store.get_decision(bob.workspace_id, dec.decision_id)
    assert result.decided_by == "alice" and result.status.value == expected
    assert svc.store.get_goal(bob.workspace_id, grant.goal_id).status == "ACTIVE"
    assert svc.store.get_grant(bob.workspace_id, grant.grant_id).status == "PENDING_CONSENT"


async def test_slack_private_modal_and_replay(make_service, outbound):
    cfg = {
        "review_connectors": {"slack": SLACK},
        "slack_allowed_team_id": "T1",
        "slack_signing_secret": "test-slack-signer",
    }
    svc = make_service(**cfg)
    grant, bob, args = question(svc)
    await deliver(svc)
    (dm,) = outbound
    assert dm.url.path == "/api/chat.postMessage"
    assert dm.headers["Authorization"] == "Bearer " + SLACK["secret"]
    msg = json.loads(dm.content)
    assert msg["channel"] == "U123"
    button = msg["blocks"][-1]["elements"][0]
    interaction = {
        "team": {"id": "T1"},
        "user": {"id": "U123"},
        "type": "block_actions",
        "trigger_id": "trigger",
        "actions": [button],
    }
    async with client_for(svc) as http:
        timestamp = str(int(time.time()))

        async def send(data, key="test-slack-signer"):
            body = urlencode({"payload": json.dumps(data)}).encode()
            ts = timestamp
            sig = hmac.digest(key.encode(), b"v0:" + ts.encode() + b":" + body, "sha256").hex()
            return await http.post(
                PATH + "slack",
                content=body,
                headers={
                    "X-Slack-Request-Timestamp": ts,
                    "X-Slack-Signature": "v0=" + sig,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )

        assert (await send(interaction, "wrong")).status_code == 401
        assert (await send(dict(interaction, user={"id": "U222"}))).status_code == 403
        assert (await send(dict(interaction, team={"id": "OTHER"}))).status_code == 403
        assert (await send(interaction)).status_code == 200
        assert len(outbound) == 2 and outbound[-1].url.path == "/api/views.open"
        modal = json.loads(outbound[-1].content)["view"]
        assert modal["private_metadata"] == button["value"]
        modal["state"] = {"values": {"answer": {"reply": {"value": "During checkout."}}}}
        submission = {
            "team": {"id": "T1"},
            "user": {"id": "U123"},
            "type": "view_submission",
            "view": modal,
        }
        assert (await send(submission)).status_code == 200
        assert (await send(submission)).json() == {"status": "duplicate"}
    assert svc.request_clarification(bob, **args).response_extract == "During checkout."
    assert svc.store.get_grant(bob.workspace_id, grant.grant_id).status == "CONSUMED"


async def test_expiry_and_no_implicit_decision_permission(make_service, outbound, monkeypatch):
    svc = make_service(review_connectors={"teams": TEAMS}, allow_private_webhooks=True)
    grant, bob, _ = question(svc)
    svc.propose_decision(
        bob, goal_id=grant.goal_id, decision_summary="Skip cache", rationale="Fresh"
    )
    await deliver(svc)
    (req,) = outbound
    body = {
        "reference": json.loads(req.content)["reference"],
        "action": "decline",
        "responder": "alice@example.org",
    }
    monkeypatch.setattr(
        "agentconnect.integrations.reviews.utc_now", lambda: utc_now() + timedelta(hours=1)
    )
    async with client_for(svc) as http:
        r = await http.post(PATH + "teams", headers={"X-AgentConnect-Key": KEY}, json=body)
        assert r.status_code == 403


async def test_declined_request_is_not_resent_and_invalid_signatures_fail(make_service, outbound):
    svc = make_service(review_connectors={"teams": TEAMS}, allow_private_webhooks=True)
    grant, bob, args = question(svc)
    await deliver(svc)
    (req,) = outbound
    with pytest.raises(ValueError):
        verify_review(req.content + b" ", req.headers, KEY)
    ts = int(time.time()) - 360
    with pytest.raises(ValueError):
        verify_review(
            req.content,
            httpx.Headers(
                {
                    "X-AgentConnect-Timestamp": str(ts),
                    "X-AgentConnect-Signature": sign_webhook_payload(
                        req.content, KEY, timestamp=ts
                    ),
                }
            ),
            KEY,
        )
    msg = verify_review(req.content, req.headers, KEY)
    async with client_for(svc) as http:
        result = await http.post(
            PATH + "teams",
            headers={"X-AgentConnect-Key": KEY},
            json={
                "responder": msg["recipient"],
                "reference": msg["reference"],
                "action": "decline",
                "reply": "Accidental text left in the answer field.",
            },
        )
    assert result.json() == {"status": "DENIED"}
    again = svc.request_clarification(bob, **args)
    assert again.grant_id == grant.grant_id and again.status == GrantStatus.DENIED
    assert again.response_extract is None
    assert await deliver(svc) == 1
    assert len(outbound) == 1


async def test_revoked_reviewer_loses_access_before_callback(make_service, outbound):
    svc = make_service(
        review_connectors={"teams": dict(TEAMS, users={"bob": "bob@example.org"})},
        allow_private_webhooks=True,
    )
    grant, bob, _ = question(svc, restricted=True)
    alice = CallerPrincipal(user_id="alice")
    second = svc.publish_context(
        bob,
        preflight_token=svc.check_goals(bob).preflight_token,
        artifact_type=ArtifactType.PROPOSAL,
        goal_id=grant.goal_id,
        expected_revision=1,
        structured_body=StructuredArtifactBody(context="Live stock checks."),
    )
    pending = svc.request_clarification(
        alice,
        goal_id=grant.goal_id,
        artifact_id=second.artifact.artifact_id,
        question="Which database?",
        reason="Latency",
    )
    await deliver(svc)
    (req,) = outbound
    svc.update_goal_acl(alice, goal_id=grant.goal_id, visibility=VisibilityScope.PRIVATE_ONLY)
    async with client_for(svc) as http:
        result = await http.post(
            PATH + "teams",
            headers={"X-AgentConnect-Key": KEY},
            json={
                "reference": json.loads(req.content)["reference"],
                "responder": "bob@example.org",
                "action": "decline",
            },
        )
    assert result.status_code == 403
    assert svc.store.get_grant(bob.workspace_id, pending.grant_id).status == "PENDING_CONSENT"


async def test_private_delivery_retries_without_public_fallback(make_service, monkeypatch):
    svc = make_service(review_connectors={"teams": TEAMS}, allow_private_webhooks=True)
    grant, bob, _ = question(svc)
    attempts = []

    async def post(self, url, **kwargs):
        attempts.append(url)
        if url == URL and attempts.count(URL) == 1:
            return httpx.Response(503)
        return httpx.Response(202)

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    await deliver(svc, "https://example.org/channel")
    assert svc.store.get_outbox_stats(bob.workspace_id)["PENDING"] == 1
    monkeypatch.setattr(
        "agentconnect.core.webhooks.utc_now", lambda: utc_now() + timedelta(minutes=1)
    )
    await deliver(svc, "https://example.org/channel")
    assert attempts.count(URL) == 2 and attempts.count("https://example.org/channel") == 1
    assert svc.store.get_outbox_stats(bob.workspace_id)["PENDING"] == 0
    assert svc.store.get_grant(bob.workspace_id, grant.grant_id).status == "PENDING_CONSENT"


def test_review_config_fails_closed(monkeypatch):
    for config in [
        {"teams": dict(TEAMS, secret="short")},
        {"teams": dict(TEAMS, url="http://example.org")},
        {"slack": SLACK},
        {"teams": dict(TEAMS, users={"alice": "x@org.com", "bob": "X@org.com"})},
        {"one": TEAMS, "two": dict(TEAMS, secret="y" * 33)},
    ]:
        with pytest.raises(ValidationError) as exc:
            Settings(_env_file=None, review_connectors=config)
        assert KEY not in str(exc.value)
    monkeypatch.setenv("AGENTCONNECT_REVIEW_CONNECTORS", json.dumps({"teams": TEAMS}))
    cfg = Settings(_env_file=None)
    assert cfg.review_connectors["teams"].users == TEAMS["users"]
    assert KEY not in str(cfg)
