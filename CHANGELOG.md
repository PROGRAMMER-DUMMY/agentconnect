# Changelog

The package metadata currently reports `0.1.0`. The changes below are in the supplied source tree and have no separate release tag. Use the Git revision when reporting behavior or comparing installations.

## Unreleased

Changes since the earlier `main` snapshot at `f9e6441`.

### Getting started

- Added optional private reviews in Slack, Microsoft Teams via Power Automate, and custom apps. Operators choose reviewers and can enable decision approval separately. Existing channel webhooks retain their notification-only behavior.

- Updated the Hub and bridge instructions so assistants look up IDs and skip optional questions. The meeting prompts now accept a discussion or notes without a goal ID. Sharing still needs authorization and a human reviewer confirms decisions.
- Goal comparisons now include each contribution's published `context` even when the author leaves `proposed_option` empty. The same goal permissions apply.
- Added a [one-command trace demo](README.md#try-the-dashboard-in-one-command) with two sample proposals and a fictional confirmed decision. It uses an in-memory database and requires no credentials.
- Added [Makefile targets](CONTRIBUTING.md#makefile-targets) for setup, serving, diagnostics and verification. The client templates use the installed executable from the supplied checkout.
- Reworked the [team guide](docs/TEAM.md), [operator guide](docs/OPERATIONS.md), [security guidance](SECURITY.md) and [interface reference](SPEC.md).

### Breaking changes and upgrades

| If you used… | What to change |
| --- | --- |
| PostgreSQL | This build supports SQLite only. Preserve your existing database and previous deployment. There is no automatic PostgreSQL migration. Validate a separate import plan before switching. |
| Local database mode for collaboration commands | Start the HTTP Hub. Set `AGENTCONNECT_URL` and `AGENTCONNECT_TOKEN` for `diff`, `confirm`, `opinions`, `decide`, `confirm-decision`, `ingest-call`, `resolve-grant`, `seed` and `watch`. Local administration still uses the Hub settings and store. |
| Zoom or Teams inbound transcript webhooks | Submit the retrieved transcript text to `POST /api/v1/transcripts/ingest` or the goal-specific endpoint. Teams outbound notifications remain available. |
| Automatic goal creation for every GitHub issue or PR | Set `AGENTCONNECT_GITHUB_GOAL_LABEL` or use the default `agentconnect` label. Review automatic transitions for linked items. |
| Automatic convergence on approval | Use `confirm-decision DECISION_ID --approve --status CONVERGED` or send `new_goal_status` on approval. |
| Older MCP parsers | Read `similar_goals_warning_framed` and `current_snapshot_framed` as untrusted framed content. Expect write-capable hints for `check_goals` and `poll_events`. |
| SSO usernames or token fallback | Review ACL identities against GitHub logins, verified email addresses or OIDC subjects. Token fallback is disabled by default with SSO. |
| OAuth prefix revocation | Use a full client ID or refresh session key. Inspect active sessions before revoking. |

Back up SQLite and the deployment configuration before upgrading. Retain the previous revision and test against a copy with outbound integrations disabled. Check user identities, access rules, retained decisions, discovery URLs and client connections. See [recovery instructions](docs/OPERATIONS.md#backup-and-recovery).

### Security and permissions

- CLI overrides pass through settings validation. Token mode rejects placeholder keys and invalid scope names. Token creation is capped at 90 days.
- Issued access tokens carry a `jti`. Revocation applies to REST, consent and MCP authentication. Malformed tokens return authentication errors.
- Scoped token issuers cannot grant extra groups, scopes, workspaces or identities without `admin:*`. OAuth refreshes cannot expand the original grant.
- OAuth discovery now advertises both `agent:read` and `agent:write`. The consent page shows the requested scopes. Existing read-only connections need fresh authorization to publish.
- Proxy trust is restricted to configured peers. OAuth links use the configured public origin. SSO verifies identity claims and binds login state to the initiating browser.
- Publishing verifies preflight tokens against the user, agent and workspace. Goal ownership controls summary edits and access changes. Email ACL entries are preserved.
- Clarification requests require write access. Approved answers are matched to the question and consumed once. Pending requests are bounded.

### Coordination and storage

- SQLite uses write-ahead logging and a busy timeout. Polling tracks user read positions independently of webhook delivery. Cleanup covers old events, delivery records and retry keys.
- Idempotency checks distinguish users and changes to visibility, ACLs, tags and external references.
- Conflict comparison recognizes equivalent metric operators. Critique escalation counts distinct unacknowledged author and evidence pairs.
- The transcript importer respects model length limits and preserves long plain-text speaker labels. Short code blocks survive scrubbing when allowed.
- Duplicate signed inbound deliveries receive successful acknowledgements. The HTTP layer shares authentication handling and offloads blocking work.

### Dashboard and deployment

- Replaced the interactive dashboard with read-only goal traces. Existing goal links open the trace directly. Use the CLI or REST API for approvals, transcript imports and other changes.
- Added `GET /api/v1/traces`. It returns visible contributions, critiques, differences, decisions and questions without changing goal status or consuming notifications. The viewer refreshes every five seconds.
- Search includes closed goals. Goal navigation supports keyboards and narrow screens.
- Compose uses one SQLite Hub, a persistent volume and a pinned tunnel image. The Docker runtime includes the installed Hub and runs as a non-root account.

## Initial implementation — 0.1.0

The initial development series introduced a shared goal board, MCP tools, review and decision records, local and HTTP transports, a dashboard, CLI, OAuth connections, SSO, notification integrations and transcript-based drafts.

For current behavior and command examples, use the [README](README.md) and [interface reference](SPEC.md).
