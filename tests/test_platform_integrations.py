"""Tests for Slack, Microsoft Teams, Discord, and GitHub webhook integrations."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
from typing import Any
from urllib.parse import urlencode

import httpx
import pytest

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.core.webhooks import dispatch_outbox_webhooks
from agentconnect.integrations.inbound import (
    handle_github_webhook,
    handle_slack_command,
    handle_teams_transcript_notification,
    handle_zoom_webhook,
    parse_github_webhook_payload,
    verify_github_signature,
    verify_slack_signature,
    verify_zoom_signature,
)
from agentconnect.integrations.notifiers import (
    detect_target_kind,
    escape_slack_mrkdwn,
    format_discord_payload,
    format_slack_payload,
    format_teams_payload,
)
from agentconnect.integrations.transcripts import parse_meeting_transcript
from agentconnect.models import (
    ArtifactType,
    CallerPrincipal,
    GoalStatus,
    OutboxEvent,
    StructuredArtifactBody,
    VisibilityScope,
    utc_now,
)
from agentconnect.security.auth import AuthenticationError
from agentconnect.storage.base import AuthorizationError
from agentconnect.storage.sqlite_store import SQLiteStore


def _sign_github(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _sign_slack(body: bytes, secret: str, ts: int) -> str:
    base = f"v0:{ts}:".encode() + body
    return "v0=" + hmac.new(secret.encode("utf-8"), base, hashlib.sha256).hexdigest()


def test_target_detection_escaping_size_guards_and_outbound_dispatch(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Formatters detect parsed hosts safely, escape Slack mrkdwn, guard 28KB, and fan out."""
    assert detect_target_kind("https://hooks.slack.com/services/T/B/X") == "slack"
    assert detect_target_kind("https://outlook.office.com/webhook/abc") == "teams"
    assert detect_target_kind("https://outlook.office365.com/webhook/abc") == "teams"
    assert detect_target_kind("https://acme.webhook.office.com/webhookb2/abc") == "teams"
    assert detect_target_kind("https://prod-01.westus.logic.azure.com/workflows/abc") == "teams"
    assert detect_target_kind("https://discord.com/api/webhooks/123/token") == "discord"
    # Subdomain spoofing must NOT classify as Discord or Slack
    assert detect_target_kind("https://hooks.slack.com.evil.example/api/webhooks") == "generic"
    assert detect_target_kind("https://discord.com.evil.example/api/webhooks/1/2") == "generic"
    assert detect_target_kind("https://custom.example/hook", hint="teams") == "teams"

    assert escape_slack_mrkdwn("<!here> check <https://evil.example|link> & deps") == (
        "&lt;!here&gt; check &lt;https://evil.example|link&gt; &amp; deps"
    )

    giant_event = OutboxEvent(
        event_id="EVT-BIG1",
        workspace_id="acme",
        event_type="ARTIFACT_PUBLISHED",
        goal_id="GOAL-AAAA1111",
        actor_user="alice<script>",
        payload={"title": "<!channel> Rate Limit", "summary": "X" * 30_000},
        created_at=utc_now(),
    )
    slack_body = format_slack_payload(giant_event, "https://hub.example/")
    assert "&lt;!channel&gt;" in slack_body["text"]

    teams_body = format_teams_payload(giant_event, "https://hub.example/")
    assert teams_body["attachments"][0]["content"]["version"] == "1.2"
    assert len(json.dumps(teams_body).encode("utf-8")) <= 26_500

    discord_body = format_discord_payload(giant_event, "https://hub.example/")
    assert len(discord_body["embeds"][0]["description"]) <= 3900

    store = SQLiteStore(str(tmp_path / "notif.db"))
    try:
        svc = AgentConnectService(
            store,
            Settings(workspace_id="acme", secret_key="notif-secret-key-0123456789abcdef0"),
        )
        alice = CallerPrincipal(
            user_id="alice",
            agent_id="claude",
            workspace_id="acme",
            scopes=["agent:read", "agent:write"],
        )
        pf = svc.check_goals(alice, query="checkout")
        svc.publish_context(
            alice,
            preflight_token=pf.preflight_token,
            artifact_type=ArtifactType.PROPOSAL,
            title="Unified API Gateway",
            summary="Coordinate Envoy gateway rollout.",
            domain_tags=["gateway", "envoy"],
            structured_body=StructuredArtifactBody(
                context="Envoy rate limit & JWT verification.",
                assumptions=["mTLS between services"],
                constraints=["p99 < 25ms"],
            ),
        )

        sent: dict[str, tuple[dict[str, str], dict[str, Any]]] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            target = request.headers.get("X-AgentConnect-Target", "")
            sent[target] = (
                {k.lower(): v for k, v in request.headers.items()},
                json.loads(request.content.decode("utf-8")),
            )
            return httpx.Response(200, text="ok")

        real_async_client = httpx.AsyncClient
        transport = httpx.MockTransport(handler)
        monkeypatch.setattr(
            httpx,
            "AsyncClient",
            lambda *a, **kw: real_async_client(*a, **{**kw, "transport": transport}),
        )

        delivered = asyncio.run(
            dispatch_outbox_webhooks(
                store,
                "acme",
                [
                    "https://hooks.slack.com/services/T1/B1/SECRET",
                    "https://outlook.office.com/webhook/T1/IncomingWebhook/XYZ",
                    "https://discord.com/api/webhooks/123456/TOKEN",
                    "https://automation.acme.example/events",
                ],
                webhook_secret="whsec_fanout",
                dashboard_base_url="https://hub.acme.example",
                allow_private_webhooks=True,
            )
        )
        assert delivered == 1
        assert set(sent.keys()) == {"slack", "teams", "discord", "generic"}
        assert "blocks" in sent["slack"][1]
        assert sent["teams"][1]["attachments"][0]["content"]["type"] == "AdaptiveCard"
        assert "embeds" in sent["discord"][1]
        assert "x-agentconnect-signature" in sent["generic"][0]
        assert "x-agentconnect-signature" not in sent["slack"][0]
    finally:
        store.close()


def test_github_webhook_fail_closed_replay_allowlist_and_pr_lifecycle(tmp_path: Any) -> None:
    """GitHub webhook validates signatures fail-closed, checks allowlists, and syncs PR state."""
    store = SQLiteStore(str(tmp_path / "gh_in.db"))
    try:
        cfg = Settings(
            auth_mode="token",
            secret_key="hub-secret-key-0123456789abcdef0123",
            github_webhook_secret="gh_secret_123",
            github_allowed_repos="acme/backend",
            workspace_id="acme",
        )
        svc = AgentConnectService(store, cfg)

        # Fail-closed when secret unconfigured even in dev unless allow_unsigned_webhooks=True
        with pytest.raises(AuthenticationError, match="not configured"):
            verify_github_signature(
                b"{}", None, Settings(auth_mode="dev", github_webhook_secret="")
            )

        open_payload = {
            "action": "opened",
            "repository": {"full_name": "acme/backend"},
            "sender": {"login": "alice-dev"},
            "pull_request": {
                "number": 99,
                "title": "Enforce idempotency keys on Stripe webhooks",
                "body": "Fixes GOAL-DEADBEEF? No, brand new PR.",
                "html_url": "https://github.com/acme/backend/pull/99",
                "url": "https://api.github.com/repos/acme/backend/pulls/99",
                "labels": [{"name": "payments"}],
            },
        }
        raw_open = json.dumps(open_payload).encode("utf-8")
        sig = _sign_github(raw_open, cfg.github_webhook_secret)
        verify_github_signature(raw_open, sig, cfg, delivery_id="deliv-1", service=svc)
        # Replay with same X-GitHub-Delivery OR omitted delivery_id rejected cleanly
        with pytest.raises(AuthenticationError, match="replay"):
            verify_github_signature(raw_open, sig, cfg, delivery_id="deliv-1", service=svc)
        verify_github_signature(raw_open, sig, cfg, delivery_id=None, service=svc)
        with pytest.raises(AuthenticationError, match="replay"):
            verify_github_signature(raw_open, sig, cfg, delivery_id=None, service=svc)

        # Form-urlencoded payload parsing
        form_bytes = urlencode({"payload": json.dumps(open_payload)}).encode("utf-8")
        assert (
            parse_github_webhook_payload(form_bytes, "application/x-www-form-urlencoded")
            == open_payload
        )

        # Opened PR seeds goal
        opened_res = handle_github_webhook(
            svc, cfg, event_name="pull_request", payload=open_payload
        )
        assert opened_res["status"] == "seeded"
        goal_id = opened_res["goals"][0]

        # Unauthorized repo blocked
        bad_repo_payload = {**open_payload, "repository": {"full_name": "evil/repo"}}
        with pytest.raises(AuthorizationError, match="AGENTCONNECT_GITHUB_ALLOWED_REPOS"):
            handle_github_webhook(svc, cfg, event_name="pull_request", payload=bad_repo_payload)

        # Unmerged external contributor PR mentioning another goal must NOT close by keyword
        alice = CallerPrincipal(
            user_id="alice",
            agent_id="codex",
            workspace_id="acme",
            scopes=["agent:read", "agent:write"],
        )
        pf = svc.check_goals(alice, query="target")
        other = svc.publish_context(
            alice,
            preflight_token=pf.preflight_token,
            artifact_type=ArtifactType.PROBLEM_SPEC,
            title="Critical Security Goal",
            summary="Should not be closed by untrusted PR comment.",
            domain_tags=["security"],
            structured_body=StructuredArtifactBody(context="Protect goal."),
        )
        untrusted_pr = {
            "action": "closed",
            "repository": {"full_name": "acme/backend"},
            "sender": {"login": "driveby"},
            "pull_request": {
                "number": 100,
                "title": f"Fixes {other.goal.goal_id}",
                "body": "",
                "html_url": "https://github.com/acme/backend/pull/100",
                "merged": True,
                "author_association": "NONE",
            },
        }
        handle_github_webhook(svc, cfg, event_name="pull_request", payload=untrusted_pr)
        assert store.get_goal("acme", other.goal.goal_id).status == GoalStatus.ACTIVE

        # Merged PR from repo member resolves seeded goal -> CONVERGED
        merge_payload = {
            "action": "closed",
            "repository": {"full_name": "acme/backend"},
            "sender": {"login": "alice-dev"},
            "pull_request": {
                "number": 99,
                "title": "Enforce idempotency keys on Stripe webhooks",
                "html_url": "https://github.com/acme/backend/pull/99",
                "merged": True,
                "author_association": "MEMBER",
            },
        }
        merged_res = handle_github_webhook(
            svc, cfg, event_name="pull_request", payload=merge_payload
        )
        assert merged_res["new_status"] == "CONVERGED"
        assert goal_id in merged_res["goals"]
        assert store.get_goal("acme", goal_id).status == GoalStatus.CONVERGED

        # Reopened PR reopens existing goal without duplicating
        reopen_payload = {
            "action": "reopened",
            "repository": {"full_name": "acme/backend"},
            "sender": {"login": "alice-dev"},
            "pull_request": {
                "number": 99,
                "title": "Enforce idempotency keys on Stripe webhooks",
                "html_url": "https://github.com/acme/backend/pull/99",
            },
        }
        reopen_res = handle_github_webhook(
            svc, cfg, event_name="pull_request", payload=reopen_payload
        )
        assert reopen_res == {"status": "reopened", "goals": [goal_id]}
        assert store.get_goal("acme", goal_id).status == GoalStatus.ACTIVE
    finally:
        store.close()


def test_slack_signature_user_mapping_acl_and_commands(tmp_path: Any) -> None:
    """Slack checks replays, maps user_id+groups, enforces ACLs, and runs slash ops."""
    store = SQLiteStore(str(tmp_path / "slack_in.db"))
    try:
        cfg = Settings(
            auth_mode="token",
            secret_key="hub-secret-key-0123456789abcdef0123",
            slack_signing_secret="slack_secret_xyz",
            slack_allowed_team_id="T_ACME",
            slack_user_map="U_ALEX=alex:payments,U_ALICE=alice:core",
            dashboard_base_url="https://hub.acme.example",
            workspace_id="acme",
        )
        svc = AgentConnectService(store, cfg)

        now_ts = int(time.time())
        body = urlencode(
            {
                "team_id": "T_ACME",
                "user_id": "U_ALEX",
                "user_name": "spoofed_admin",
                "text": "list payments",
            }
        ).encode("utf-8")
        sig = _sign_slack(body, cfg.slack_signing_secret, now_ts)
        verify_slack_signature(body, str(now_ts), sig, cfg, now=now_ts, service=svc)

        # Replay rejected; stale/future timestamps rejected; missing secret fails closed
        with pytest.raises(AuthenticationError, match="replay"):
            verify_slack_signature(body, str(now_ts), sig, cfg, now=now_ts, service=svc)
        with pytest.raises(AuthenticationError, match="replay window"):
            verify_slack_signature(body, str(now_ts - 400), sig, cfg, now=now_ts)
        with pytest.raises(AuthenticationError, match="replay window"):
            verify_slack_signature(body, str(now_ts + 120), sig, cfg, now=now_ts)
        with pytest.raises(AuthenticationError, match="not configured"):
            verify_slack_signature(body, str(now_ts), sig, Settings(slack_signing_secret=""))

        # URL verification challenge
        challenge_resp = handle_slack_command(
            svc,
            cfg,
            raw_form_body=json.dumps({"type": "url_verification", "challenge": "abc123"}).encode(
                "utf-8"
            ),
        )
        assert challenge_resp == {"challenge": "abc123"}

        # Seed a PROJECT_ACL goal for group:payments
        alex = CallerPrincipal(
            user_id="alex",
            agent_id="claude-desktop",
            workspace_id="acme",
            groups=["payments"],
            scopes=["agent:read", "agent:write"],
        )
        pf = svc.check_goals(alex, query="idempotency")
        pub = svc.publish_context(
            alex,
            preflight_token=pf.preflight_token,
            artifact_type=ArtifactType.PROPOSAL,
            title="Stripe Webhook Idempotency",
            summary="Require Idempotency-Key header on payout endpoints.",
            domain_tags=["payments"],
            visibility=VisibilityScope.PROJECT_ACL,
            acl_principals=["group:payments"],
            structured_body=StructuredArtifactBody(context="Prevents double-charge."),
        )

        # /agentconnect list -> sees payments goal via mapped user U_ALEX + group:payments
        list_resp = handle_slack_command(svc, cfg, raw_form_body=body)
        assert pub.goal.goal_id in list_resp["text"]

        # Spoofed user_name="alex" with unmapped user_id U_EVIL must NOT access group:payments
        unmapped_body = urlencode(
            {
                "team_id": "T_ACME",
                "user_id": "U_EVIL",
                "user_name": "alex",
                "text": f"diff {pub.goal.goal_id}",
            }
        ).encode("utf-8")
        unmapped_resp = handle_slack_command(svc, cfg, raw_form_body=unmapped_body)
        assert unmapped_resp["response_type"] == "ephemeral"
        assert "not mapped" in unmapped_resp["text"]

        # Wrong team_id returns HTTP 200 ephemeral error
        wrong_team_body = urlencode(
            {"team_id": "T_OTHER", "user_id": "U_ALEX", "text": "list"}
        ).encode("utf-8")
        wrong_team_resp = handle_slack_command(svc, cfg, raw_form_body=wrong_team_body)
        assert "team_id is not authorized" in wrong_team_resp["text"]

        # Add direct HumanOpinion and verify Slack diff shows both opinions + blocks
        alex_human = alex.model_copy(
            update={"scopes": ["agent:read", "agent:write", "human:confirm"]}
        )
        svc.set_human_opinion(
            alex_human,
            goal_id=pub.goal.goal_id,
            opinion="Slack direct opinion check.",
        )
        diff_body = urlencode(
            {"team_id": "T_ACME", "user_id": "U_ALEX", "text": f"diff {pub.goal.goal_id}"}
        ).encode("utf-8")
        diff_resp = handle_slack_command(svc, cfg, raw_form_body=diff_body)
        assert diff_resp["response_type"] == "ephemeral"
        assert "blocks" in diff_resp
        assert "Slack direct opinion check." in diff_resp["blocks"][1]["text"]["text"]

        # /agentconnect recap creates PENDING_HUMAN draft (never directly CONFIRMED from Slack)
        recap_body = urlencode(
            {
                "team_id": "T_ACME",
                "user_id": "U_ALEX",
                "text": f"recap {pub.goal.goal_id} Agreed in Slack to enforce Redis key TTL 24h",
            }
        ).encode("utf-8")
        recap_resp = handle_slack_command(svc, cfg, raw_form_body=recap_body)
        assert "PENDING_HUMAN" in recap_resp["text"]
        assert "https://hub.acme.example/?goal=" in recap_resp["text"]
        assert len(svc.compare_goal(alex, pub.goal.goal_id).pending_decisions) == 1

        # Missing args & help return clean ephemeral usage
        help_resp = handle_slack_command(
            svc,
            cfg,
            raw_form_body=urlencode(
                {"team_id": "T_ACME", "user_id": "U_ALEX", "text": "diff"}
            ).encode(),
        )
        assert "Usage:" in help_resp["text"]
    finally:
        store.close()


def test_transcript_parser_teams_vtt_zoom_webhooks_and_staged_pending_human(tmp_path) -> None:
    from agentconnect.models import DecisionStatus, VerificationState
    from agentconnect.storage.sqlite_store import SQLiteStore

    cfg = Settings(
        sqlite_path=tmp_path / "transcripts.db",
        secret_key="transcripts-test-secret-key-32-bytes!",
        dashboard_base_url="https://hub.acme.example",
        meeting_speaker_map="Alex Morgan=alex,Jordan Lee=jordan",
        zoom_webhook_secret="zoom-secret-12345",
        teams_transcript_webhook_secret="teams-client-state-xyz",
    )
    store = SQLiteStore(cfg.sqlite_path)
    svc = AgentConnectService(store, cfg)
    try:
        # 1. >55k chars multi-speaker Teams WebVTT parses via chunked scrubbing cleanly
        filler_cues = "\n\n".join(
            f"00:0{idx // 60:01d}:{idx % 60:02d}.000 --> "
            f"00:0{idx // 60:01d}:{(idx % 60) + 1:02d}.000\n"
            f"<v Alex Morgan>Discussing shard key layout iteration {idx} for checkout cache.</v>"
            for idx in range(520)
        )
        vtt_sample = (
            "WEBVTT\n\n" + filler_cues + "\n\n00:09:10.000 --> 00:09:14.000\n"
            "<v Jordan Lee>We must keep p99 under 15ms and avoid DynamoDB.</v>\n\n"
            "00:09:15.000 --> 00:09:20.000\n"
            "<v Guest Contractor>Should we store SSN 123-45-6789? Wait no.</v>\n"
        )
        assert len(vtt_sample) > 50_000
        parsed = parse_meeting_transcript(
            vtt_sample,
            speaker_map=cfg.parsed_meeting_speaker_map(),
            secret_policy="redact",
        )
        assert "alex" in parsed.speakers
        assert "jordan" in parsed.speakers
        assert "guest:guest-contractor" in parsed.speakers
        assert any("CHECK ASR" in w and "15ms" in w for w in parsed.asr_warnings)
        assert "ssn_pii" in parsed.redactions_applied
        assert "123-45-6789" not in parsed.speaker_summaries["guest:guest-contractor"]

        # 2. Staged ingestion -> AGENT_HYPOTHESIS + PENDING_HUMAN, zero raw VTT in DB
        alex = CallerPrincipal(user_id="alex", agent_id="human-cli")
        staged = svc.ingest_call_transcript(
            alex,
            transcript_text=vtt_sample,
            title="Checkout Cache Call",
            external_ref="teams://mtg-99",
        )
        assert staged["raw_transcript_discarded"] is True
        assert staged["artifact"]["verification_state"] == VerificationState.AGENT_HYPOTHESIS.value
        assert staged["decision"]["status"] == DecisionStatus.PENDING_HUMAN.value
        assert "WEBVTT" not in json.dumps(staged["artifact"])

        # 3. Zoom CRC validation + signed transcript webhook + replay rejection
        crc_resp = handle_zoom_webhook(
            svc,
            cfg,
            payload={"event": "endpoint.url_validation", "payload": {"plainToken": "plain123"}},
        )
        expected_crc = hmac.new(b"zoom-secret-12345", b"plain123", hashlib.sha256).hexdigest()
        assert crc_resp["encryptedToken"] == expected_crc

        zoom_payload = json.dumps(
            {
                "event": "recording.transcript_completed",
                "payload": {
                    "object": {
                        "uuid": "z-uuid-1",
                        "topic": f"Sync for {staged['goal']['goal_id']}",
                        "transcript_text": "Alex Morgan: Agreed on Redis Cluster under 20ms.",
                    }
                },
            }
        ).encode("utf-8")
        now_ts = str(int(time.time()))
        zoom_sig = (
            "v0="
            + hmac.new(
                b"zoom-secret-12345", f"v0:{now_ts}:".encode() + zoom_payload, hashlib.sha256
            ).hexdigest()
        )
        verify_zoom_signature(zoom_payload, now_ts, zoom_sig, cfg, service=svc)
        with pytest.raises(Exception, match="replay"):
            verify_zoom_signature(zoom_payload, now_ts, zoom_sig, cfg, service=svc)
        z_res = handle_zoom_webhook(svc, cfg, payload=json.loads(zoom_payload.decode("utf-8")))
        assert z_res["status"] == "staged"
        assert z_res["decision"]["status"] == "PENDING_HUMAN"

        # 4. Teams notification rejects wrong clientState and stages valid clientState
        with pytest.raises(Exception, match="clientState"):
            handle_teams_transcript_notification(
                svc, cfg, payload={"value": [{"clientState": "wrong"}]}
            )
        t_res = handle_teams_transcript_notification(
            svc,
            cfg,
            payload={
                "value": [
                    {
                        "subscriptionId": "sub-1",
                        "resource": "call-42",
                        "clientState": "teams-client-state-xyz",
                        "subject": "Teams Architecture Sync",
                        "transcript_vtt": (
                            "WEBVTT\n\n00:00:01.000 --> 00:00:04.000\n"
                            "<v Alex Morgan>We must use PostgreSQL.</v>"
                        ),
                    }
                ]
            },
        )
        assert t_res["notifications"] == 1
        assert t_res["results"][0]["status"] == "staged"
    finally:
        store.close()
