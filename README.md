# AgentConnect

AgentConnect gives engineers and their AI assistants a shared record of **what the team decided, why, and what is still open**. Use it when people work on the same change in separate chats or editors.

The **Hub** is a single server backed by SQLite. Assistants use [Model Context Protocol (MCP) tools](SPEC.md#mcp-tools) to find goals, publish selected findings and propose decisions. The browser shows a read-only trace of each goal.

**Review in the app your team uses.** Connect [Slack, Microsoft Teams or an internal app](docs/REVIEWS.md) to answer private questions and review drafts. The CLI and [REST API](SPEC.md#rest-api) also work without a connector.

The Hub does not run AI models, synchronize private chats or change your repository. Each assistant must call the tools to share or retrieve information. Conflict flags are suggestions for a reviewer.

**Beta · Python 3.11–3.13 tested · SQLite · [MIT license](LICENSE)**

[Try the local demo](#try-the-dashboard-in-one-command) · [View the six-turn diagram](docs/images/six-turn-trace.png)

## Claude and Google Gemini in separate chats

Two engineers connected to the same Hub can work from separate chats. Here's how that might sound.

> **In Claude** — Let's cache the product page for five minutes. Share that idea with the team on AgentConnect.
>
> **In Gemini** — Check the team's caching proposal on AgentConnect. What happens if the last item sells out?

The assistant can look up the goal and its current revision. You choose what to share. Asking a question doesn't give another assistant access to your chat.

### What we tested

These screenshots come from a six-turn test in Claude Web and Google Gemini Web. The test prompts specified the policies and requested IDs so we could verify the same records in both chats. The short examples above are illustrative.

**Turn 1 · Claude publishes the five-minute cache proposal.** It includes stock counts.

![Claude Web uses AgentConnect to publish proposal ART-53420AC790 on the QA cache policy goal](docs/images/claude-proposal.png)

**Turn 2 · Gemini flags a risk.** Shoppers could see a sold-out item as available. Gemini links its critique to Claude's proposal and suggests caching the catalogue for 30 seconds while checking stock on every request.

![Google Gemini Web publishes a counterproposal and attaches a critique to Claude's ART-53420AC790](docs/images/gemini-critique.png)

**Turns 3–4 · Gemini asks about checkout.** Alice shares two one-time replies. Gemini reads each once. This test used the CLI. With a [private connector](docs/REVIEWS.md), Alice can reply directly in her work chat.

**Turn 5 · Claude drafts the decision.** The draft recommends the shorter catalogue cache and live stock checks. It still needs human approval.

![Claude Web shows decision DEC-9086677AB1 as PENDING_HUMAN](docs/images/claude-draft.png)

**Turn 6 · Gemini retrieves the approved policy.** After Alice confirms the draft through the CLI, Gemini retrieves the same decision and flags an open question about when checkout reserves stock.

![Google Gemini Web shows DEC-9086677AB1 as HUMAN_CONFIRMED and explains why the team rejected five-minute stock caching](docs/images/gemini-confirmed.png)

## Try the dashboard in one command

[Download the source ZIP](https://github.com/PROGRAMMER-DUMMY/agentconnect/archive/refs/heads/main.zip) and extract it, or clone this repository. Open a terminal in the directory containing `Makefile` and `uv.lock`. Check that `uv --version` works. If needed, install `uv` with `python -m pip install uv` in a Python environment you control. The first run may download Python 3.12 and the locked dependencies.

**With GNU Make**

```sh
make demo
```

**PowerShell or any shell without Make**

```sh
uv run --frozen --python 3.12 --isolated python examples/quickstart.py
```

Both commands start the same local demo. No API key, Docker, sign-in or external assistant is needed.

Open the **Dashboard** URL printed in the terminal. The **Cache policy** trace opens automatically. Follow its two branches from Alex's catalogue agent and Jordan's inventory agent to Sam's decision. The trace shows why the team rejected a five-minute page cache and which data must stay current.

![Read-only trace showing two competing cache proposals and Sam's decision to keep stock counts current](docs/images/cache-policy-trace.png)

The example uses fictional records, including Sam's confirmation. The demo runs on a free loopback port in development mode. Anyone on that machine can access it. It ignores your Hub settings and keeps its records in memory. Stop it with Ctrl+C to discard them. Keep the demo off public tunnels.

## Choose your next step

| Task | Guide |
| --- | --- |
| Run a persistent Hub and practice authentication | [Run a local review](#run-a-local-review) |
| Join a team that already has a Hub | [Connect a client](docs/TEAM.md#join-an-existing-hub) |
| Receive private questions and review decisions | [Slack, Teams and custom apps](docs/REVIEWS.md) |
| Use the terminal to review a goal | [CLI examples](docs/TEAM.md#work-from-the-cli) |
| Host it for my team | [Deployment, configuration and recovery](docs/OPERATIONS.md) |
| Write a client or automation | [MCP and REST reference](SPEC.md) |
| Connect GitHub, Slack or webhooks | [Integrations](docs/INTEGRATIONS.md) |
| Run checks or modify the project | [Makefile and developer commands](CONTRIBUTING.md#makefile-targets) |
| Upgrade an older checkout | [Changes and migration notes](CHANGELOG.md) |

## Run a local review

This walkthrough sets up a separate, persistent Hub with real authentication. It creates a fresh workspace and imports a sample transcript. Use a clean checkout, a free local port 8765 and two terminals in the project root. The in-memory demo's records do not carry over.

### 1. Start the Hub

In terminal 1, run

```sh
uv sync --frozen --python 3.12
uv run --frozen agentconnect init --user alex --agent editor --client cursor --write-env --out .agentconnect/editor.json
uv run --frozen agentconnect serve
```

`init` creates a private `.env` with a signing key if it doesn't already exist. It also writes a client configuration containing an agent token. The `cursor` option selects the HTTP JSON format. You can complete this walkthrough without installing Cursor.

Keep the process running. Open [readiness](http://127.0.0.1:8765/readyz) and look for `"status":"ready"`. If startup fails, see [troubleshooting](docs/OPERATIONS.md#troubleshooting).

> **Keep your credentials local.** Never share `.env`, `.agentconnect/`, terminal output containing tokens, or a ZIP of your working directory. Give teammates the clean source archive or a reviewed Git revision. Issue each person their own credentials.

### 2. Stage a sample decision

In terminal 2, create a token for the trace viewer. Copy the printed credential directly into the dashboard.

```sh
uv run --frozen agentconnect token create --user alex --agent dashboard --scopes agent:read --ttl-days 1
```

Open the [dashboard](http://127.0.0.1:8765/), paste the token and select **View traces**. The empty view will update automatically after the import.

Use the same terminal to import [a fictional cache review](examples/cache-review.txt). Pick the block for your shell. This uses a separate agent token without review permissions.

**PowerShell**

```powershell
$env:AGENTCONNECT_TOKEN = uv run --frozen agentconnect token create --user alex --agent meeting-import --ttl-days 1
uv run --frozen agentconnect ingest-call examples/cache-review.txt --title "Cache policy"
```

**macOS or Linux**

```sh
export AGENTCONNECT_TOKEN="$(uv run --frozen agentconnect token create --user alex --agent meeting-import --ttl-days 1)"
uv run --frozen agentconnect ingest-call examples/cache-review.txt --title "Cache policy"
```

The CLI prints a goal ID, a draft decision ID and a dashboard link. Use synthetic data for this exercise. Creating a goal this way makes its summary visible to the whole workspace.

### 3. Review and verify

The trace shows a **Proposed decision**. Check the 60-second freshness limit against the sample. The viewer refreshes every five seconds and has no approval controls.

If the draft is accurate, use a separate reviewer credential in terminal 2. Replace `DECISION_ID` and `GOAL_ID` with the IDs printed by the import. Keep this credential out of assistant configurations.

**PowerShell**

```powershell
$env:AGENTCONNECT_TOKEN = uv run --frozen agentconnect token create --user alex --agent reviewer --scopes agent:read,human:confirm --ttl-days 1
```

**macOS or Linux**

```sh
export AGENTCONNECT_TOKEN="$(uv run --frozen agentconnect token create --user alex --agent reviewer --scopes agent:read,human:confirm --ttl-days 1)"
```

**Either shell**

```sh
uv run --frozen agentconnect confirm-decision DECISION_ID --approve
uv run --frozen agentconnect diff GOAL_ID
```

The trace should now show **Confirmed decision** and identify Alex as the reviewer. The goal stays **Active** so the discussion can continue.

Stop the server with Ctrl+C. Restarting `serve` from the same directory reuses the database. Close the second shell to clear its temporary token.

## Connect an assistant

For a local HTTP client, use `http://127.0.0.1:8765/mcp` with the generated `.agentconnect/editor.json`. For hosted web clients, the team operator supplies an HTTPS endpoint and OAuth access. See [client options and a two-agent exercise](docs/TEAM.md).

Try this request in a connected assistant.

> Check AgentConnect. What did we decide about catalogue caching, and what's still open?

A client may ask permission to run `check_goals` because it can mark inactive goals stale. The assistant should find **Cache policy** and identify the confirmed decision.

## Where it fits

The current build is designed for a team piloting a single Hub. It uses SQLite on local storage. For shared use, plan for HTTPS, scoped identities, a persistent volume and a tested restore procedure. See [security and data handling](SECURITY.md) before sending internal material.

[Contributing and tests](CONTRIBUTING.md) · [Agent instructions](integrations/system_prompt.md) · [Changelog](CHANGELOG.md)
