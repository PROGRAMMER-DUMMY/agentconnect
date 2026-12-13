# Connect team services

[Operator guide](OPERATIONS.md) · [Access controls](../SECURITY.md) · [REST reference](../SPEC.md#rest-api)

All integrations on this page are optional. Configure them on the Hub, restart the service and check `GET /api/v1/integrations/status`. Test with a disposable goal and a private test destination first.

For **two-way private reviews**, use the [Slack app manifest, Teams workflow templates or custom connector](REVIEWS.md). Channel webhooks below are for team notifications. They never receive clarification requests or replies.

## Meeting transcripts

Use plain text with `Speaker: text` lines, WebVTT or SRT. [The sample](../examples/cache-review.txt) works without a meeting provider account. Set `AGENTCONNECT_URL` and `AGENTCONNECT_TOKEN` in the client shell. The token needs read and write scopes.

```sh
uv run --frozen agentconnect ingest-call examples/cache-review.txt --title "Cache policy"
uv run --frozen agentconnect ingest-call examples/cache-review.txt --goal GOAL_ID --ref meeting-2026-12-01
```

The first command creates a new `TEAM_PUBLIC` goal. The second appends to an existing goal. Replace `GOAL_ID` first and check its access list. If `--ref` is omitted the CLI sends the filename. Use a non-sensitive reference.

For automation, send JSON to `POST /api/v1/transcripts/ingest` or `POST /api/v1/goals/{goal_id}/transcript`. Supply transcript text directly. Zoom and Teams event notifications containing only a link or recording ID are unsupported. Your approved integration must obtain the text before submitting it.

```json
{
  "title": "Cache policy",
  "transcript_text": "Alex: We must keep cache entries under 60 seconds old.\nJordan: How will we monitor hit rate?",
  "external_ref": "meeting-2026-12-01"
}
```

- `transcript_text` accepts 5–250,000 characters, subject to the HTTP body limit. Optional inputs include `decision_summary`, `rationale`, `accepted_constraints`, `rejected_options` and `open_questions`. Use `expected_revision` for an existing goal when coordinating concurrent edits.
- Set `AGENTCONNECT_MEETING_SPEAKER_MAP=Alex=alex,Jordan=jordan` for known speaker labels. The mapping attributes remarks without granting permissions to speakers.
- HTTP 201 means the Hub staged a proposal and a `PENDING_HUMAN` decision. Check `speakers`, `asr_warnings` and `redactions_applied`. Open the trace at `confirm_url` and check numbers and negations against the original. A reviewer can approve through the [CLI](TEAM.md#work-from-the-cli) or API.

## Single sign-on

Configure the Hub as an OAuth client of your identity provider. Separately, MCP clients use the Hub as their authorization server. The two registrations have different callback URLs.

1. Configure [public HTTPS routing](OPERATIONS.md#https-and-routing). Register the exact upstream redirect URI `https://hub.example.com/oauth/sso/callback` with your identity provider.
2. Set `AGENTCONNECT_SSO_CLIENT_ID` and `AGENTCONNECT_SSO_CLIENT_SECRET` privately. Choose one provider and define the allowed users or domains.
3. Review the dashboard permissions below, restart the Hub and test with one allowed account and one excluded account. Complete sign-in in the browser session that began it.

Example for a generic OpenID Connect provider, with credentials injected separately

```dotenv
AGENTCONNECT_OAUTH_ENABLED=true
AGENTCONNECT_SSO_PROVIDER=oidc
AGENTCONNECT_SSO_ISSUER_URL=https://id.example.com
AGENTCONNECT_SSO_ALLOWED_USERS=alex@example.com,jordan@example.com
AGENTCONNECT_SSO_ALLOW_ANY_USER=false
AGENTCONNECT_SSO_ALLOW_TOKEN_FALLBACK=false
AGENTCONNECT_SSO_DASHBOARD_GRANT_HUMAN_CONFIRM=false
```

| Provider | Identity used by the Hub |
| --- | --- |
| `github` | Lowercase GitHub login. Verified addresses can satisfy an email allowlist. |
| `google` | Verified email when available, otherwise a valid subject identifier |
| `oidc` | Verified email or subject identifier. Use the issuer URL for discovery. Userinfo and ID token subjects must agree when both are present. |

An allowlisted user **or** an allowed verified email domain can grant access. Adding `AGENTCONNECT_SSO_ALLOWED_DOMAINS=example.com` alongside a list of users broadens access to that domain. With both lists empty, sign-in is denied by default. `AGENTCONNECT_SSO_DEFAULT_GROUPS` applies to every SSO identity. Check for overlap with existing manually issued user IDs and group ACLs.

The viewer is read-only. The SSO cookie also works with the REST API and grants `human:confirm` by default. The example disables this so that only separately authorized reviewers can approve. Token fallback on the OAuth consent page is off by default with SSO enabled. MCP consent delegates agent read and write scopes only.

## GitHub

Use `POST https://hub.example.com/api/v1/integrations/github/webhook` for issue and pull request events. Configure a unique matching `AGENTCONNECT_GITHUB_WEBHOOK_SECRET` on both sides and restrict sources.

```dotenv
AGENTCONNECT_GITHUB_ALLOWED_REPOS=example/catalogue,example/storefront
AGENTCONNECT_GITHUB_GOAL_LABEL=agentconnect
```

- Open a test issue without the label. No goal should be created. Apply the configured label and check that a linked goal appears. A valid signed replay is acknowledged as a duplicate.
- Linked items can reopen existing goals. A merged PR can converge linked goals. Closing an item without a merge can close a linked goal. A merged PR from an owner, member or collaborator can also refer to a goal using text such as `Fixes GOAL-0123456789`.
- **Review this automation before enabling it.** GitHub transitions can record a `HUMAN_CONFIRMED` decision automatically. The label controls new goal creation. It does not gate all transitions on already linked goals.

## Slack

Point a slash command at `POST https://hub.example.com/api/v1/integrations/slack/command`. Set `AGENTCONNECT_SLACK_SIGNING_SECRET` and the expected `AGENTCONNECT_SLACK_ALLOWED_TEAM_ID`. Map Slack IDs to the intended Hub accounts and groups.

```dotenv
AGENTCONNECT_SLACK_USER_MAP=U0123=alex:platform|ops,U0456=jordan:platform
```

With a nonempty map, unmapped users are refused. Test `/agentconnect list cache` and `/agentconnect diff GOAL_ID`. The command `/agentconnect recap GOAL_ID summary text` stages a decision for review. Outbound Slack notifications use a separate webhook URL.

## Outbound notifications

| Variable | Destination |
| --- | --- |
| `AGENTCONNECT_SLACK_WEBHOOK_URL` | Slack |
| `AGENTCONNECT_TEAMS_WEBHOOK_URL` | Microsoft Teams notifications |
| `AGENTCONNECT_DISCORD_WEBHOOK_URL` | Discord |
| `AGENTCONNECT_WEBHOOK_URLS` | Comma-separated webhook URLs with automatic format detection |
| `AGENTCONNECT_WEBHOOK_SECRET` | Separate HMAC key for generic webhook payloads |

Use HTTPS endpoints with public destinations. Keep webhook URLs private. Delivery skips restricted goals and clarification events. Treat the destination as having access to shared goal information. Agent polling operates independently of webhook delivery.

For a generic receiver, read `X-AgentConnect-Timestamp` and `X-AgentConnect-Signature`. The signature format is `t=<timestamp>,v1=<hex>`. Verify the HMAC-SHA256 of the timestamp, a literal dot and the exact request bytes using the shared webhook secret. Compare signatures in constant time and reject stale or repeated deliveries. Design the receiver to tolerate retries.

The HTTP worker checks for notifications every two seconds by default and allows five attempts. Inspect outbox counts with `agentconnect doctor --json` from the Hub environment. A status check alone does not prove a message arrived. Verify receipt at the destination.

## Import existing decisions

Use `admin:seed,agent:read,agent:write` for an importer. The service searches for related goals and publishes imported records. Review input for private material first. Seeded goals are workspace-visible by default.

- For architecture decision records (ADRs), run `uv run --frozen agentconnect seed --adr-dir /srv/decisions`. The directory must be on the **server** and inside `AGENTCONNECT_ALLOWED_ADR_ROOT`. For Docker, mount the approved directory read-only. The importer reads top-level Markdown files and identifies records by filename.
- For GitHub, run `uv run --frozen agentconnect seed --github-repo example/catalogue`. The CLI can send `GITHUB_TOKEN` from its environment to the Hub. Use a trusted deployment and a narrowly scoped token.
