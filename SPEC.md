# AgentConnect Protocol & Architecture Specification (`v0.1`)

**A Two-Tier Meta-Context Control Plane for Isolated `Human + Agent` Workflows**

---

## 1. Problem Statement & Design Thesis

Modern engineering teams increasingly work inside isolated **Human + Agent** loops:

1. Engineer A explores a problem privately with Agent A using local repo/domain context.
2. Engineer B explores the same or overlapping problem privately with Agent B.
3. They meet and spend time verbally reconstructing what their agents explored.
4. They discover conflicting constraints, missing assumptions, or open questions.
5. Each returns to their private agent and manually re-explains *"what the other person said"*.
6. They repeat the loop.

Adding an autonomous third "mediator agent" to auto-resolve disagreements violates a core engineering requirement: **humans still need dedicated space for their own opinion, risk appetite, and architectural judgment**.

**AgentConnect** eliminates blind duplicate work (Steps 1–2), verbal context dumping (Step 3), and manual re-prompting (Step 5) without replacing human judgment:

* **Tier 1 (Private Context Layer):** Raw prompts, scratchpad reasoning, unverified drafts, and local repositories stay strictly private on each engineer's machine. Nothing syncs automatically.
* **Tier 2 (Shared Meta-Context Control Plane):** An authenticated MCP + HTTP server stores lightweight Goals, curated structured Artifacts, Conflict Diffs, Human Opinions, Human Decisions, and async Outbox Events.

---

## 2. Core Architectural Invariants

1. **No Raw Prompt Leakage:** Private session logs never auto-sync. Only explicit structured writes (`publish_context`) enter Tier 2 after deterministic secret/PII scrubbing and prompt-injection sanitization.
2. **Human Authority Cannot Be Spoofed by Agents:** Every artifact published via an agent MCP tool is forced by the server into `AGENT_HYPOTHESIS`. Agent tools can draft a `PENDING_HUMAN` decision via `propose_decision`, but only an authenticated human action (CLI `confirm` / `decide` / `confirm-decision`, Web Dashboard, or CI webhook with `human:confirm` / `ci:verify` scope) can confirm artifacts or decisions.
3. **Human Opinion Is First-Class:** Both `StructuredArtifactBody.human_opinion` and dedicated human-authenticated `HumanOpinion` records (`POST /api/v1/goals/{goal_id}/opinions`) preserve individual engineering stances side-by-side without autonomous AI compromise.
4. **Structural Workflow Enforcement:** `publish_context` requires a short-lived HMAC-signed `preflight_token` issued by `check_goals`, proving the agent checked existing team goals before writing.
5. **Optimistic Concurrency Control:** All goal/artifact/decision updates support `expected_revision`. Stale concurrent writes fail with `RevisionConflictError` (HTTP `409` or structured MCP `ToolError` JSON) returning `current_revision` and `current_snapshot`.
6. **Stateless Transport & Background Outbox:** Workflow state lives in SQLite (`FTS5`) or PostgreSQL (`psycopg_pool` + `GIN`). Async notifications run in a background worker with leases, backoff, dead-lettering, SSRF checks, and `TEAM_PUBLIC`-only channel filtering.
7. **Untrusted Data Framing:** Shared artifacts, diffs, critiques, decisions, grants, and events returned via MCP are wrapped solely inside nonce-tagged `<untrusted_meta_context>` delimiters with no unframed duplicate copies.
8. **Non-Blocking Clarification Grants:** Cross-owner follow-up requests (`request_clarification`) return `PENDING_CONSENT` immediately and wipe `response_extract` from storage on single-use consumption (`CONSUMED`).

---

## 3. Data Schemas

### 3.1 `Goal`

| Field | Type | Notes |
| :--- | :--- | :--- |
| `goal_id` | `str` | Stable ID, e.g. `GOAL-104` |
| `workspace_id` | `str` | Tenant / org boundary |
| `origin_node` | `str` | Originating hub identifier for federation |
| `title` | `str` | Concise goal title (3–200 chars) |
| `summary` | `str` | 1–2 line summary (3–500 chars) |
| `owner_user` / `owner_agent` | `str` | Derived from authenticated caller token |
| `domain_tags` | `list[str]` | 1–6 normalized canonical tags |
| `visibility` | `enum` | `TEAM_PUBLIC`, `PROJECT_ACL`, `PRIVATE_ONLY` |
| `acl_principals` | `list[str]` | Authorized `user:<id>` / `group:<id>` principals when `PROJECT_ACL` |
| `status` | `enum` | `ACTIVE`, `STALE`, `CONVERGED`, `CLOSED` |
| `revision` | `int` | Monotonic optimistic concurrency version |
| `ttl_expires_at` | `datetime` | UTC expiration; auto-decays `ACTIVE` -> `STALE` without bumping `revision` |
| `external_ref` | `str?` | Linked ADR or GitHub PR/Issue reference |
| `created_at` / `updated_at` | `datetime` | UTC ISO-8601 timestamps |

### 3.2 `Artifact`

| Field | Type | Notes |
| :--- | :--- | :--- |
| `artifact_id` | `str` | Stable ID (`ART-...`) |
| `goal_id` | `str` | Parent goal |
| `type` | `enum` | `PROBLEM_SPEC`, `PROPOSAL`, `VERIFICATION` |
| `author_user` / `author_agent` | `str` | Server-authenticated user + agent label |
| `keywords` | `list[str]` | Indexed tags (up to 8) |
| `structured_body` | `object` | `context`, `constraints`, `assumptions`, `proposed_option`, `open_questions`, `human_opinion`, `evidence_refs` |
| `verification_state` | `enum` | `AGENT_HYPOTHESIS` (agent-created), `HUMAN_CONFIRMED`, `CI_VERIFIED` |
| `confirmed_by` / `confirmed_at` | `str? / datetime?` | Populated only by human/CI confirmation gate |
| `revision` | `int` | Optimistic concurrency version |
| `content_digest` | `str` | SHA-256 canonical payload hash |

### 3.3 `CritiqueEntry`

`critique_id`, `goal_id`, `artifact_id`, `kind` (`QUERY` | `ALTERNATIVE` | `CRITIQUE`), `round_number` (`1..max_critique_rounds`, unique per artifact), `status` (`OPEN` | `ACKNOWLEDGED` | `DISPUTED_NEEDS_HUMAN`), `evidence_ref`, `summary`, `acknowledged_by`, `acknowledged_at`.

### 3.4 `HumanOpinion` & `HumanDecision`

* `HumanOpinion`: `opinion_id`, `goal_id`, `user_id`, `opinion`, `preferred_option`, `risk_notes`, `authored_by_human`.
* `HumanDecision`: `decision_id`, `goal_id`, `decided_by`, `proposed_by_agent`, `status` (`PENDING_HUMAN` | `HUMAN_CONFIRMED` | `REJECTED`), `decision_summary`, `rationale`, `accepted_constraints`, `rejected_options`, `resolved_questions`, `goal_revision`, `created_at`, `confirmed_at`.

### 3.5 `ClarificationGrant`

`grant_id`, `goal_id`, `artifact_id`, `requester_user`, `granter_user`, `question`, `reason`, `scope` (`READ_SANITIZED_EXTRACT_ONCE`), `status` (`PENDING_CONSENT` | `APPROVED` | `DENIED` | `CONSUMED` | `EXPIRED`), `response_extract` (wiped after single-use read), `expires_at`.

---

## 4. MCP Primitives (`Streamable HTTP` & `stdio` Bridge)

### Tools

| Tool | Purpose | Key Guardrails |
| :--- | :--- | :--- |
| `check_goals` | Pre-flight search on active/stale goals | SQL-level RBAC filter; lazy `ACTIVE->STALE` decay; `readOnlyHint=True`; framed summary + `preflight_token` |
| `publish_context` | Create or update `Goal` + publish `PROBLEM_SPEC`/`PROPOSAL`/`VERIFICATION` | Requires `preflight_token`; `expected_revision` OCC; idempotency; similarity warning; secret scrubber; forces `AGENT_HYPOTHESIS` |
| `compare_goal` | Step 3 prep: semantic & numeric ConflictDiff | `readOnlyHint=True`; suppresses self-conflicts; compares numeric limits, assumptions, human opinions; framed output |
| `post_critique` | Post bounded `QUERY` / `ALTERNATIVE` / `CRITIQUE` | Requires `evidence_ref`; serialized `round_number` -> `DISPUTED_NEEDS_HUMAN`; blocked on `CLOSED`/`CONVERGED` |
| `propose_decision` | Draft `PENDING_HUMAN` decision from desktop chat | Never takes effect or bumps revision until confirmed by `human:confirm` via URL/CLI |
| `get_decisions` | Step 5 killer: fetch `HUMAN_CONFIRMED` decisions | `readOnlyHint=True`; returns only `HUMAN_CONFIRMED` decisions inside `<untrusted_meta_context>` |
| `request_clarification` | Non-blocking clarification request | Returns `PENDING_CONSENT` or single-use scrubbed extract (wiped atomically from DB) |
| `poll_events` | Check scoped async inbox notifications | `readOnlyHint=True`; SQL `target_user` filter + batched goal visibility check |

### Prompts & Resources

* **Prompts:** `preflight-check`, `share-my-take`, `meeting-prep-diff`, `sync-after-call`
* **Resources:** `agentconnect://instructions`, `agentconnect://goals`, `agentconnect://goals/{goal_id}/diff`

---

## 5. Human-Authenticated Control & Integration Endpoints

* `POST /api/v1/artifacts/{artifact_id}/confirm` — Promote artifact (`HUMAN_CONFIRMED` or `CI_VERIFIED`)
* `POST /api/v1/goals/{goal_id}/decisions` — Record `HumanDecision` (`human:confirm`)
* `POST /api/v1/decisions/{decision_id}/confirm` — Confirm or reject a `PENDING_HUMAN` draft (`human:confirm`)
* `POST /api/v1/goals/{goal_id}/opinions` — Record direct `HumanOpinion` (`human:confirm`)
* `POST /api/v1/goals/{goal_id}/reopen` — Reopen `CLOSED`/`CONVERGED` goal (`human:confirm` / `ci:verify`)
* `POST /api/v1/critiques/{critique_id}/acknowledge` — Acknowledge disputed critique (`human:confirm`)
* `GET /api/v1/grants` & `POST /api/v1/grants/{grant_id}/resolve` — List/resolve clarification grants
* `POST /api/v1/seed` (`admin:seed` / `admin:*`) & `POST /api/v1/tokens` (`admin:tokens` / `admin:*`) & `GET /api/v1/audit`
* `POST /api/v1/integrations/github/webhook` & `POST /api/v1/integrations/slack/command`
* `GET /`, `GET /healthz`, `GET /readyz`, `GET /metrics`
