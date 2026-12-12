# AgentConnect

AgentConnect gives engineers and their AI assistants a shared record of **what the team decided, why, and what is still open**. Use it when people work on the same change in separate chats or editors.

For example, one assistant suggests caching an entire product page for five minutes. Another points out that customers could see an item as available after it sells out. An engineer compares both proposals and decides to cache descriptions for 30 seconds while checking stock on every request. A third assistant can retrieve that decision before changing the checkout code.

![Read-only trace showing two competing cache proposals and Sam's decision to keep stock counts current](docs/images/cache-policy-trace.png)

*The [local demo](#try-the-dashboard-in-one-command) uses fictional data. The trace updates as agents publish findings and people record decisions.*

The **Hub** is a single server backed by SQLite. Assistants use [Model Context Protocol (MCP) tools](SPEC.md#mcp-tools) to find goals, publish selected findings and propose decisions. The browser shows a read-only trace of each goal. Engineers record decisions through the CLI or [REST API](SPEC.md#rest-api).

The Hub does not run AI models, synchronize private chats or change your repository. Each assistant must call the tools to share or retrieve information. Conflict flags are suggestions for a reviewer.

**Beta · Python 3.11–3.13 tested · SQLite · [MIT license](LICENSE)**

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

The example uses fictional records, including Sam's confirmation. The demo runs on a free loopback port in development mode. Anyone on that machine can access it. It ignores your Hub settings and keeps its records in memory. Stop it with Ctrl+C to discard them. Keep the demo off public tunnels.

## Choose your next step

| Task | Guide |
| --- | --- |
| Run a persistent Hub and practice authentication | [Run a local review](#run-a-local-review) |
| Join a team that already has a Hub | [Connect a client](docs/TEAM.md#join-an-existing-hub) |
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

> Search AgentConnect for "cache" with check_goals. For the matching goal, use compare_goal and get_decisions. Report the goal ID, confirmed constraints and unresolved questions. Keep proposals separate from confirmed decisions. Do not publish anything.

A client may ask permission to run `check_goals` because it can mark inactive goals stale. The assistant should find **Cache policy** and identify the confirmed decision.

## Where it fits

The current build is designed for a team piloting a single Hub. It uses SQLite on local storage. For shared use, plan for HTTPS, scoped identities, a persistent volume and a tested restore procedure. See [security and data handling](SECURITY.md) before sending internal material.

[Contributing and tests](CONTRIBUTING.md) · [Agent instructions](integrations/system_prompt.md) · [Changelog](CHANGELOG.md)
