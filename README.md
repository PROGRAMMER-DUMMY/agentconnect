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

### 2. Initialize Workspace, Secret Key & Client Config

```bash
# Generate .env + user token + client MCP snippet (claude, cursor, gemini, stdio-dev)
uv run agentconnect init --user atharva --agent agent-atharva-01 --client claude --write-env
```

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
uv run agentconnect token create --user atharva --agent agent-atharva-01 --scopes agent:read,agent:write,human:confirm
uv run agentconnect token create --user pruthviraj --agent agent-pruthviraj-01 --scopes agent:read,agent:write,human:confirm
```

Inspect diffs, confirm hypotheses, and broadcast post-meeting human decisions:

```bash
# Seed Goal Board from local ADRs or GitHub issues/PRs
uv run agentconnect seed --adr-dir ./docs/adr --user atharva

# Inspect Goal diff before a sync
uv run agentconnect diff GOAL-XXXXXXXX --user atharva

# Human confirmation (impossible for an LLM agent to self-grant)
uv run agentconnect confirm ART-XXXXXXXX --user atharva --state HUMAN_CONFIRMED

# Record post-meeting human decision delta (Step 5 killer)
uv run agentconnect decide GOAL-XXXXXXXX \
  --user atharva \
  --summary "Use key-prefix isolation with volatile-lfu for non-billing keys" \
  --rationale "Accept 1.5ms overhead to guarantee zero billing lock eviction risk" \
  --constraint "Billing keys must reside under billing:* persistent prefix" \
  --reject "Global volatile-lfu without prefix isolation"

# Approve a pending clarification request with a scrubbed extract
uv run agentconnect resolve-grant GRT-XXXXXXXX --user atharva --approve --extract "Spike peaked at 420k QPS"

# Watch live async events (conflicts, decisions, clarification requests)
uv run agentconnect watch --user pruthviraj
```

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
