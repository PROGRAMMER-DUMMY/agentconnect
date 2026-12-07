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
* **Tier 2 (Shared Meta-Context Control Plane):** An authenticated MCP + HTTP server stores lightweight Goals, curated structured Artifacts, Conflict Diffs, Human Decisions, and async Outbox Events.

---

## 2. Core Architectural Invariants

1. **No Raw Prompt Leakage:** Private session logs never auto-sync. Only explicit structured writes (`publish_context`) enter Tier 2 after deterministic secret/PII scrubbing and markdown instruction sanitization.
2. **Human Authority Cannot Be Spoofed by Agents:** Every artifact published via an agent MCP tool is forced by the server into `AGENT_HYPOTHESIS`. Only an authenticated human action (CLI `confirm` / `decide`, Web Dashboard, or CI webhook with `human:confirm` scope) can create a `HumanDecision` or promote an artifact to `HUMAN_CONFIRMED` / `CI_VERIFIED`.
3. **Human Opinion Is First-Class:** Artifacts explicitly store `human_opinion` alongside `constraints`, `assumptions`, `proposed_option`, and `open_questions`. Competing options and human opinions are surfaced side-by-side (`compare_goal`), never silently merged by an agent.
4. **Structural Workflow Enforcement:** Cross-model prompt drift makes system instructions unreliable. `publish_context` requires a short-lived HMAC-signed `preflight_token` issued by `check_goals`, proving the agent checked existing team goals before writing.
5. **Optimistic Concurrency Control:** All goal/artifact updates carry `expected_revision`. Stale concurrent writes fail with a `RevisionConflictError` (HTTP `409`) returning the latest revision and diff so agents reconcile instead of overwriting.
6. **Stateless Transport:** All workflow state is persisted in SQLite (`FTS5` BM25) or PostgreSQL. Every tool invocation passes explicit IDs and revisions, making horizontal scaling and reconnects safe.
7. **Untrusted Data Framing:** Every shared artifact, critique, or decision retrieved via MCP is wrapped in nonce-tagged `<untrusted_meta_context>` delimiters with explicit prompt-injection warnings.
8. **Non-Blocking Clarification Grants:** Cross-owner follow-up requests (`request_clarification`) return `PENDING_CONSENT` immediately and deliver scoped, scrubbed answer extracts—never raw full session transcripts.

---

## 3. Data Schemas

### 3.1 `Goal`

| Field | Type | Notes |
| :--- | :--- | :--- |
| `goal_id` | `str` | Stable ID, e.g. `GOAL-104` |
| `workspace_id` | `str` | Tenant / org boundary (e.g. `pubmatic-adtech`) |
| `origin_node` | `str` | Originating hub identifier for future federation |
| `title` | `str` | Concise goal title (max 200 chars) |
| `summary` | `str` | 1–2 line summary (max 500 chars) |
| `owner_user` | `str` | Derived from authenticated caller token |
| `owner_agent` | `str` | Calling agent identifier |
| `domain_tags` | `list[str]` | 2–5 canonical tags (validated/normalized against controlled vocab) |
| `visibility` | `enum` | `TEAM_PUBLIC`, `PROJECT_ACL`, `PRIVATE_ONLY` |
| `acl_principals` | `list[str]` | Authorized users/groups when `visibility = PROJECT_ACL` |
| `status` | `enum` | `ACTIVE`, `STALE`, `CONVERGED`, `CLOSED` |
| `revision` | `int` | Monotonic optimistic concurrency version |
| `ttl_expires_at` | `datetime` | Auto-decays `ACTIVE` -> `STALE` after TTL (default 24h) |
| `created_at` / `updated_at` | `datetime` | UTC ISO-8601 timestamps |

### 3.2 `Artifact`

| Field | Type | Notes |
| :--- | :--- | :--- |
| `artifact_id` | `str` | Stable ID, e.g. `ART-882` |
| `goal_id` | `str` | Parent goal |
| `type` | `enum` | `PROBLEM_SPEC`, `PROPOSAL`, `VERIFICATION` |
| `author_user` / `author_agent` | `str` | Server-authenticated user + agent label |
| `keywords` | `list[str]` | Indexed tags (1–8) |
| `structured_body` | `object` | `context`, `constraints`, `assumptions`, `proposed_option`, `open_questions`, `human_opinion`, `evidence_refs` |
| `verification_state` | `enum` | `AGENT_HYPOTHESIS` (agent-created), `HUMAN_CONFIRMED`, `CI_VERIFIED` |
| `confirmed_by` / `confirmed_at` | `str? / datetime?` | Populated only by human/CI confirmation gate |
| `revision` | `int` | Optimistic concurrency version |
| `content_digest` | `str` | SHA-256 canonical payload hash |

### 3.3 `CritiqueEntry`

| Field | Type | Notes |
| :--- | :--- | :--- |
| `critique_id` | `str` | Stable ID (`CRT-...`) |
| `goal_id` / `artifact_id` | `str` | Target goal & artifact |
| `kind` | `enum` | `QUERY`, `ALTERNATIVE`, `CRITIQUE` |
| `round_number` | `int` | Bounded `1..max_critique_rounds` (default `2`) |
| `status` | `enum` | `OPEN`, `ACKNOWLEDGED`, `DISPUTED_NEEDS_HUMAN` |
| `evidence_ref` | `str` | Required concrete repo path/line or failing check |
| `summary` | `str` | Concise scrubbed technical point |

Exceeding `max_critique_rounds` transitions the thread automatically to `DISPUTED_NEEDS_HUMAN` and emits an outbox event.

### 3.4 `HumanDecision` (Step 5 Delta)

| Field | Type | Notes |
| :--- | :--- | :--- |
| `decision_id` | `str` | Stable ID (`DEC-...`) |
| `goal_id` | `str` | Parent goal |
| `decided_by` | `str` | Authenticated human principal (`human:confirm` scope required) |
| `decision_summary` | `str` | Concise choice made after human review |
| `rationale` | `str` | Engineering judgment / trade-off explanation |
| `accepted_constraints` | `list[str]` | Binding constraints going forward |
| `rejected_options` | `list[str]` | Options explicitly ruled out |
| `resolved_questions` | `dict[str, str]` | Answers to open questions |
| `revision` | `int` | Goal revision at decision time |

### 3.5 `ClarificationGrant`

Non-blocking consent record bound strictly to `(requester_user, target_artifact_id, single_use_ttl)`:

* Statuses: `PENDING_CONSENT`, `APPROVED`, `DENIED`, `CONSUMED`, `EXPIRED`.
* When approved by `granter_user`, stores a **secret-scrubbed answer extract** (`response_extract`) rather than exposing raw private transcripts.

---

## 4. MCP Tool Contract (`Streamable HTTP` & `stdio`)

| Tool | Purpose | Key Guardrails |
| :--- | :--- | :--- |
| `check_goals` | Pre-flight search on active/stale goals | RBAC visibility filter; triggers lazy `ACTIVE->STALE` decay; returns compact summaries (`max_tokens` budget) + HMAC `preflight_token` |
| `publish_context` | Create or update a `Goal` + publish `PROBLEM_SPEC`/`PROPOSAL` | Requires valid `preflight_token`; enforces `expected_revision`; checks goal similarity duplicates; scrubs secrets/PII; forces `AGENT_HYPOTHESIS` |
| `compare_goal` | Step 3 prep: structured diff across artifacts | Computes shared constraints, conflicting constraints/proposals, human opinions, open questions, and recent human decisions inside `<untrusted_meta_context>` delimiters |
| `post_critique` | Post bounded `QUERY` / `ALTERNATIVE` / `CRITIQUE` | Requires `evidence_ref`; caps at `max_critique_rounds` -> `DISPUTED_NEEDS_HUMAN`; secret-scrubbed |
| `get_decisions` | Step 5 killer: fetch `HUMAN_CONFIRMED` decisions & deltas | Supports `since_revision`; wraps payload with clear authority attribution (`HUMAN_CONFIRMED` vs `AGENT_HYPOTHESIS`) |
| `request_clarification` | Non-blocking request for owner clarification | Immediately returns `PENDING_CONSENT` or returns single-use scrubbed extract if `APPROVED` (never blocks waiting for an offline human) |
| `poll_events` | Check async inbox notifications for caller | Returns scoped events (`CONFLICT_DETECTED`, `DECISION_RECORDED`, `CLARIFICATION_REQUESTED`, `DISPUTED_NEEDS_HUMAN`) |

---

## 5. Human-Authenticated Control Endpoints (Not Exposed as Agent MCP Tools)

* `POST /api/v1/artifacts/{artifact_id}/confirm` — Promote artifact to `HUMAN_CONFIRMED` or `CI_VERIFIED` (requires `human:confirm` or `ci:verify` scope).
* `POST /api/v1/goals/{goal_id}/decisions` — Record a `HumanDecision` delta (requires `human:confirm` scope) and broadcast to outbox webhooks + agent `get_decisions`.
* `POST /api/v1/grants/{grant_id}/resolve` — Approve (with scrubbed extract) or deny a `ClarificationGrant` (caller must match `granter_user`).
* `POST /api/v1/seed` — Seed goals from Markdown ADRs or GitHub PRs/Issues.
* `GET /` — Lightweight Control Dashboard showing Goals, Conflict Diffs, Pending Human Escalations, and Human Decisions.

---

## 6. Federation & v0.2 Roadmap

Every `Goal`, `Artifact`, and `HumanDecision` records `workspace_id`, `origin_node`, and `content_digest`. v0.1 ships as a production-ready **Shared Team Hub** (`Streamable HTTP` + `stdio` bridge + async webhook outbox). v0.2 adds signed hub-to-hub push replication over OIDC/mTLS for cross-organization collaboration.
