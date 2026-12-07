# AgentConnect

**Two-tier meta-context control plane and MCP server for isolated `Human + Agent` engineering workflows.**

> Keep local reasoning, prompts, and repositories strictly private—while sharing curated goals, constraint diffs, open questions, and authoritative human decisions across your team without raw chat leakage or autonomous AI consensus overriding human judgment.

---

## Why AgentConnect?

When two engineers explore the same architectural or debugging problem with separate coding agents (`Claude Code`, `Cursor`, `Gemini CLI`, etc.), teams get trapped in a manual sync loop:

1. **Engineer A** explores options privately with Agent A.
2. **Engineer B** explores the same problem privately with Agent B using different repo/domain context.
3. They meet and spend time verbally reconstructing what their agents suggested.
4. They discover missing constraints, conflicting assumptions, or new open questions.
5. Each engineer goes back to their own agent and manually re-explains *"what the other person said"*.

**AgentConnect** breaks the loop at Steps 1–2 and Step 5 while explicitly preserving space for human opinion and engineering judgment:

* **Pre-Flight Radar (`check_goals`):** Agents check active/stale team goals via `FTS5` BM25 search before duplicating work (enforced structurally by a short-lived HMAC `preflight_token`).
* **Curated Structured Artifacts (`publish_context`):** Only dense, secret-scrubbed JSON specs/proposals enter Tier 2—never raw transcripts.
* **Constraint & Opinion Diff (`compare_goal`):** Surfaces overlapping constraints, conflicting assumptions, open questions, and explicit `human_opinion` entries side-by-side for fast human review.
* **Human Authority Gate (`agentconnect confirm` / `agentconnect decide`):** Agent MCP tools can only write `AGENT_HYPOTHESIS`. Only authenticated humans (via CLI, Web Dashboard, or CI webhook) can promote `HUMAN_CONFIRMED` / `CI_VERIFIED` or publish a `HumanDecision` delta (`get_decisions`) back to all local agents.
* **Zero-Trust Security Built In:** Deterministic secret/PII scrubbing, indirect prompt-injection sanitization + nonce-tagged `<untrusted_meta_context>` framing, RBAC visibility scopes (`TEAM_PUBLIC`, `PROJECT_ACL`, `PRIVATE_ONLY`), optimistic concurrency (`expected_revision`), non-blocking clarification grants (`PENDING_CONSENT`), and signed webhook outbox events.

---

## 60-Second Quickstart (Local or Team Hub)

### 1. Install with `uv`

```bash
uv sync
# Optional: install `agentconnect` globally onto PATH for IDE client configs
uv tool install .
```

### 2. Initialize Workspace, Secret Key & Desktop Client Config

For **Claude Desktop**, **Gemini Desktop**, **Claude Code**, **Cursor**, or **Codex** (use `--uvx` for zero-clone setup directly from GitHub):

```bash
# Create .env (persistent 32+ byte secret key) + agent token (no human:confirm scope)
uv run agentconnect init --user alex --client claude --write-env

# Or generate a zero-clone uvx config snippet for any teammate's desktop app:
uv run agentconnect init --user jordan --client claude --uvx --url https://your-team-hub/mcp
```

Supported `--client` targets: `claude`, `claude-web`, `cursor`, `gemini`, `gemini-web`, `codex`, `stdio-dev`.

### Connecting Anywhere: Claude Web (`claude.ai`) & Gemini Web (`gemini.google.com`)

AgentConnect exposes **OAuth 2.1 + PKCE + Dynamic Client Registration (`/register`, `/authorize`, `/token`, `/.well-known/oauth-protected-resource`)** out of the box when `AGENTCONNECT_AUTH_MODE=token`:

1. **One-command HTTPS tunnel (from any laptop via `cloudflared`):**
   ```bash
   uv run agentconnect tunnel --user alex
   ```
   Or on your own HTTPS domain / Cloud Run / reverse proxy:
   ```bash
   AGENTCONNECT_PUBLIC_URL=https://mcp.yourdomain.com uv run agentconnect serve --host 0.0.0.0 --port 8765
   ```
2. **Paste the printed `https://.../mcp` URL** into:
   - **Claude Web:** *Settings -> Connectors -> Add custom connector* (`uv run agentconnect init --client claude-web --user alex --url https://.../mcp`)
   - **Gemini Web:** *Settings -> Connected Apps -> Custom Apps* (`uv run agentconnect init --client gemini-web --user alex --url https://.../mcp`)
3. When the browser opens `/oauth/consent`, paste your AgentConnect token (`agentconnect token create --user alex`). Web connectors only receive `agent:read` and `agent:write` scopes—never `human:confirm` or `admin:*`.

### 3. Start the Shared Team Hub Server (Streamable HTTP + Web Dashboard)

```bash
uv run agentconnect serve --transport http --host 127.0.0.1 --port 8765
```

* **MCP Streamable HTTP endpoint:** `http://127.0.0.1:8765/mcp`
* **Web Control Dashboard:** `http://127.0.0.1:8765/`
* **Health Check:** `http://127.0.0.1:8765/healthz`

### 4. Bridge Any `stdio`-Only Local Coding Agent Across the Network

```bash
AGENTCONNECT_TOKEN="<your-jwt>" uv run agentconnect bridge --url http://your-team-hub:8765/mcp
```

---

## Human-in-the-Loop CLI Commands

Create scoped tokens for teammates and CI:

```bash
uv run agentconnect token create --user alex --agent agent-alex-01 --scopes agent:read,agent:write,human:confirm
uv run agentconnect token create --user jordan --agent agent-jordan-01 --scopes agent:read,agent:write,human:confirm
```

Inspect diffs, confirm hypotheses, and broadcast post-meeting human decisions:

```bash
# Seed Goal Board from local ADRs or GitHub issues/PRs
uv run agentconnect seed --adr-dir ./docs/adr --user alex

# Inspect Goal diff before a sync
uv run agentconnect diff GOAL-XXXXXXXX --user alex

# Human confirmation (impossible for an LLM agent to self-grant)
uv run agentconnect confirm ART-XXXXXXXX --user alex --state HUMAN_CONFIRMED

# Record post-meeting human decision delta (Step 5 killer)
uv run agentconnect decide GOAL-XXXXXXXX \
  --user alex \
  --summary "Use key-prefix isolation with volatile-lfu for non-billing keys" \
  --rationale "Accept 1.5ms overhead to guarantee zero billing lock eviction risk" \
  --constraint "Billing keys must reside under billing:* persistent prefix" \
  --reject "Global volatile-lfu without prefix isolation"

# Approve a pending clarification request with a scrubbed extract
uv run agentconnect resolve-grant GRT-XXXXXXXX --user alex --approve --extract "Spike peaked at 420k QPS"

# Watch live async events (conflicts, decisions, clarification requests)
uv run agentconnect watch --user jordan
```

---

## Real-World Team Example (Slack, Teams, GitHub & Local IDEs)

Suppose **Alex** (Ad-Serving team, using **Cursor**) and **Jordan** (Billing team, using **Claude Code**) work on separate laptops on services that share a Redis cluster:

1. **10:00 AM — Alex starts exploring in Cursor:**
   His agent automatically runs `check_goals(query="redis eviction")` -> gets a `preflight_token`, sees no active goal yet, and publishes a `PROPOSAL` (`volatile-lfu` with 15m TTL) + Alex's `human_opinion` (*"Prefer keeping a single cluster"*).
   * Slack/Teams receives a formatted Block Kit / Adaptive Card notification linking directly to `/?goal=GOAL-...`.
2. **10:25 AM — Jordan investigates a billing lock issue in Claude Code:**
   Before starting from scratch, his agent runs `check_goals(query="redis")` -> immediately spots Alex's `GOAL-...`, publishes Billing's constraints (*"Billing locks must never be evicted"*), his alternative (`billing:*` key-prefix isolation), his `human_opinion`, and an evidence-backed critique (`services/billing/lock_store.py:71`).
3. **10:40 AM — Pre-meeting Conflict Diff (No verbal context-dumping):**
   Instead of both engineers explaining their agent sessions for 20 minutes, either opens `http://<hub>:8765/?goal=GOAL-...` or runs `/agentconnect diff GOAL-...` in Slack and sees the shared constraints, the exact competing proposal conflict, both human opinions, and 2 open questions.
4. **10:45 AM — 5-Minute Human Judgment & Decision Sync (Eliminates Step 5):**
   Alex and Jordan decide to accept +1.5ms overhead for `billing:*` prefix isolation and record the decision once via the Dashboard or `agentconnect decide ...`.
   * Slack/Teams broadcasts the `HUMAN_CONFIRMED` decision to the channel.
   * Both Cursor and Claude Code immediately pull the exact constraints and rationale via `get_decisions` on their next turn—zero manual re-prompting.
5. **PR Merge — Zero Ghost Goals:**
   When their PR merges on GitHub, the GitHub webhook (`POST /api/v1/integrations/github/webhook`) automatically transitions the goal to `CONVERGED`.

---

## Slack, Microsoft Teams, Discord & GitHub Integrations

Configure outbound channel notifications and inbound hooks via environment variables (see [.env.example](.env.example)):

| Integration | Env Vars | Behavior |
| :--- | :--- | :--- |
| **Slack Outbound** | `AGENTCONNECT_SLACK_WEBHOOK_URL` | Sends Block Kit notifications for goals, escalations, clarifications, and human decisions |
| **Slack Slash Command** | `AGENTCONNECT_SLACK_SIGNING_SECRET` | `POST /api/v1/integrations/slack/command` handles `/agentconnect list` & `/agentconnect diff <GOAL-ID>` with `v0` HMAC verification |
| **Microsoft Teams** | `AGENTCONNECT_TEAMS_WEBHOOK_URL` | Sends Adaptive Card v1.2 notifications compatible with Teams / Power Automate workflows |
| **Discord** | `AGENTCONNECT_DISCORD_WEBHOOK_URL` | Sends color-coded Discord Embed alerts |
| **GitHub PR/Issue Sync** | `AGENTCONNECT_GITHUB_WEBHOOK_SECRET` | `POST /api/v1/integrations/github/webhook` verifies `X-Hub-Signature-256`, seeds opened PRs/issues, and auto-converges/closes goals on merge/close |
| **Generic Webhooks** | `AGENTCONNECT_WEBHOOK_URLS`, `AGENTCONNECT_WEBHOOK_SECRET` | Sends raw `OutboxEvent` JSON signed with `X-AgentConnect-Signature: t=...,v1=...` |

---

## Docker Team Deployment

```bash
cp .env.example .env
# Edit AGENTCONNECT_SECRET_KEY in .env
docker compose up -d
```

To enable the optional PostgreSQL backend:

```bash
AGENTCONNECT_STORAGE_BACKEND=postgres \
AGENTCONNECT_POSTGRES_DSN=postgresql://agentconnect:agentconnect@postgres:5432/agentconnect \
docker compose --profile postgres up -d
```

---

## Architecture & Protocol

See [SPEC.md](SPEC.md) for the complete wire schemas, trust model, RBAC scopes, MCP tool contracts, and v0.2 multi-hub federation roadmap, and [integrations/system_prompt.md](integrations/system_prompt.md) for the client system instructions.

## Development & Testing

```bash
uv sync --extra dev
uv run ruff check src tests
uv run mypy src
uv run pytest -v
```
