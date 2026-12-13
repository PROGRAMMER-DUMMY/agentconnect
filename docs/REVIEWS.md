# Private reviews in work chat

When Bob asks his assistant to check an assumption with Alice, she gets the question and the reason in her work app. She can **Reply** or **Decline**. Bob can ask his assistant "Did Alice get back to us?" The assistant checks notifications and collects an approved reply once. The Hub cannot resume a closed chat on its own.

| I use | Start here | What I need |
| --- | --- | --- |
| Slack | [Install a Slack app](#slack) | Permission to install an app and an HTTPS Hub |
| Microsoft Teams | [Create a private flow](#microsoft-teams) | Power Automate with HTTP actions and the Teams connector |
| An internal app, another chat service or email | [Connect a trusted adapter](#custom-apps) | A private HTTPS receiver and authenticated users |
| A shared notification channel | [Outbound notifications](INTEGRATIONS.md#outbound-notifications) | A webhook URL for team-visible updates |

## Choose who can respond

The operator configures `AGENTCONNECT_REVIEW_CONNECTORS` as a single JSON object in a private environment or secret manager. Its default is `{}`. Use token mode with a persistent signing key. Restart the Hub after configuration changes. The examples below use the same variable, so combine their entries into one object when using several apps.

- Map each Hub user to one verified, individual account. Never map a distribution list, group, shared channel or bot. Each mapping **authorizes the app to represent that reviewer** for the actions enabled on that connector. Verify the person agrees before enabling delivery.
- `clarifications` defaults to `true`. Only the contribution's author receives the request. An approved answer must contain 1–1,500 characters. The usual expiry is 30 minutes. Answers pass through the Hub scrubber. The Hub clears the extract when the requester consumes it. Chat clients and workflow logs may retain copies.
- `decisions` defaults to `false`. Enable it explicitly to let the goal owner **Approve** or **Reject** a draft. The card expires after 24 hours. The decision stays pending until reviewed. Approval leaves the goal status unchanged.
- The Hub checks access before sending and again on response. The connector uses the mapped identity, with groups from an existing Slack user mapping where available. For other connectors, use explicit user ACLs or ownership for restricted goals. Unmapped requests remain available through the [CLI and REST API](TEAM.md#work-from-the-cli).
- Only pending items still in the delivery queue are eligible. Existing pending jobs may be delivered when you first enable the worker. Older jobs that already completed are not resent.

## Slack

1. Replace `hub.example.com` in the [Slack app manifest](../integrations/reviews/slack-manifest.json). Create an app from the [manifest](https://docs.slack.dev/reference/app-manifest/) and install it in your workspace. The bot uses `chat:write` for [direct messages](https://docs.slack.dev/reference/methods/chat.postMessage/).
2. Copy the workspace ID, app signing secret, bot token and intended reviewer's member ID. Use credentials from the same installation. Configure the Hub with your values.

```dotenv
AGENTCONNECT_SLACK_ALLOWED_TEAM_ID=T01234567
AGENTCONNECT_SLACK_SIGNING_SECRET=REPLACE_WITH_APP_SIGNING_SECRET
AGENTCONNECT_REVIEW_CONNECTORS='{"slack":{"kind":"slack","secret":"xoxb-REPLACE_WITH_BOT_TOKEN","users":{"alice":"U01234567"},"decisions":true}}'
```

3. Confirm interactivity points to `https://hub.example.com/api/v1/integrations/reviews/slack`. Use the connector name `slack`. No channel webhook or slash command is required. If you already use `AGENTCONNECT_SLACK_USER_MAP`, keep the identities consistent.
4. Send a test question. **Reply** opens a [private modal](https://docs.slack.dev/surfaces/modals/). Only submitting it sends the answer. The Hub verifies [Slack's signature](https://docs.slack.dev/authentication/verifying-requests-from-slack/), timestamp, workspace, reviewer and request reference.

## Microsoft Teams

Use a Power Automate flow with a private chat and a server-side HTTP action. A channel notification URL alone cannot receive the reviewer's response. The supplied files are templates for the steps below.

1. Generate a random callback key and its separate trigger credential in a private terminal. Keep both out of chat, source control and screenshots.

```sh
python -c "import hmac,secrets; k=secrets.token_urlsafe(32); print('Callback key',k); print('Trigger credential',hmac.digest(k.encode(),b'teams-trigger-v1','sha256').hex())"
```

2. Create a flow with [When an HTTP request is received](https://learn.microsoft.com/en-us/power-automate/oauth-authentication). Paste the [request schema](../integrations/reviews/teams-trigger.json). The Hub supports a signed trigger URL with a shared header. If your tenant requires Entra authentication, use a trusted gateway to authenticate the Hub and forward requests. Keep the generated URL private.
3. Require the trigger credential in a trigger condition **before** posting a card. Replace the placeholder in the expression below. Restrict recipients to your test users or organization. Enable [secure inputs and outputs](https://learn.microsoft.com/en-us/power-automate/guidance/coding-guidelines/use-secure-inputs-outputs-triggers) for sensitive steps.

```text
@equals(triggerOutputs()?['headers']?['X-AgentConnect-Trigger'], 'TRIGGER_CREDENTIAL')
```

4. Acknowledge receipt with HTTP 202 within five seconds, before waiting for the human. Deduplicate on `event_id` if your flow might retry. Add [Post adaptive card and wait for a response](https://learn.microsoft.com/en-us/power-automate/create-adaptive-cards). Rename the action `Review`. Post as the Flow bot in **Chat with Flow bot** to `triggerBody()?['recipient']`. Use `triggerBody()?['card']` for the card, or `string(triggerBody()?['card'])` for a text input. Keep the reference outside the card.
5. After the response, POST the [callback body](../integrations/reviews/teams-response.json) to the fixed URL `https://hub.example.com/api/v1/integrations/reviews/teams` with `Content-Type: application/json` and `X-AgentConnect-Key` set to the callback key. Take the email from the authenticated Teams responder. Verify the field names against the outputs in your tenant. Never substitute the intended recipient for the actual responder.
6. Save the flow. Set the Hub configuration with the signed URL, callback key and the exact email Teams returns.

```dotenv
AGENTCONNECT_REVIEW_CONNECTORS='{"teams":{"kind":"teams","url":"https://REPLACE_WITH_FLOW_URL","secret":"REPLACE_WITH_CALLBACK_KEY","users":{"alice":"alice@example.org"},"decisions":true}}'
```

Test both buttons with a non-sensitive question. A successful HTTP 202 only acknowledges the flow. Verify the Hub callback succeeds before reporting completion to the reviewer.

## Custom apps

Use a small adapter in the receiving app. The [Python client](../src/agentconnect/integrations/review_client.py) ships with AgentConnect. Keep the callback key and destination URL in server-side configuration. Use an independent random key of at least 32 characters per connector. Connector names start with a lowercase letter and can include lowercase letters, numbers, underscores and hyphens up to 32 characters.

```dotenv
AGENTCONNECT_REVIEW_CONNECTORS='{"internal":{"kind":"generic","url":"https://internal.example.org/private/reviews","secret":"REPLACE_WITH_RANDOM_CALLBACK_KEY","users":{"alice":"member-12"}}}'
```

1. Verify `X-AgentConnect-Signature` against the exact bytes of the request with the connector key. Use the [timestamp and HMAC format](INTEGRATIONS.md#outbound-notifications). Reject stale requests and deduplicate by `event_id`. Persist the request privately and return a 2xx within five seconds.
2. Deliver `message` as plain text only to `recipient`. Enforce `expires_at`. Render only the listed `actions`. Treat text from other people as untrusted. Keep the opaque `reference` on the server.
3. Verify the responder's identity with your own application before forwarding a choice. For email, link to an authenticated review page. Never approve by following a GET link. The callback key authorizes the adapter to assert the responder's identity.
4. POST JSON to `/api/v1/integrations/reviews/internal` on the Hub with the connector's `X-AgentConnect-Key` header. Replace `internal` with your configured connector name. Use `reply` with an answer or `decline` for clarifications, and `approve` or `reject` for decisions.

Python adapters can import `verify_review` and `send_response` from `agentconnect.integrations.review_client`. Pass the raw bytes, HTTP headers and private key to `verify_review`. After an authenticated human chooses a response, call `send_response(callback_url, key, review, authenticated_user=user_id, action="reply", reply=text)`. Repeating a declined question returns the same denial until its expiry.

Example event

```json
{
  "event_id": "EVT-EXAMPLE",
  "event_type": "CLARIFICATION_REQUESTED",
  "recipient": "member-12",
  "reference": "<opaque value from Hub>",
  "message": "When does checkout reserve stock?",
  "actions": ["reply", "decline"],
  "expires_at": "2027-01-01T12:30:00+00:00"
}
```

Example callback

```json
{
  "reference": "<same opaque value>",
  "responder": "member-12",
  "action": "reply",
  "reply": "At checkout."
}
```

The Hub returns a status such as `APPROVED`, `DENIED`, `HUMAN_CONFIRMED` or `REJECTED`. A reply never appears in the callback response. HTTP 400 indicates invalid content, 401 means connector authentication failed, and 403 covers a mismatched reviewer, forbidden action or inactive reference. A repeated response cannot apply twice. Replayed signed Slack deliveries can return `200` with `duplicate`.

## Verify the setup

Run `make test-reviews` or the equivalent command below. The tests exercise a real local Hub and receiver plus simulated Slack and Teams requests. They need no provider credentials.

```sh
uv run --frozen --extra dev python -m pytest -q tests/test_reviews.py tests/test_mcp_http_e2e.py::test_live_private_review_connector
```

For a connected workspace, inspect `channels.private_reviews` in `agentconnect doctor --json` or `GET /api/v1/integrations/status`. Check `outbox.DEAD_LETTER` for delivery failures. The default worker allows five attempts. Test with two accounts. Ask one to share a proposal, then have the other ask its author a specific question. Confirm only the author receives it, the requester can collect the reply once, and the trace contains no answer text.
