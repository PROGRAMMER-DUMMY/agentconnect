# AgentConnect

Give separate AI assistants a shared record of engineering decisions. One assistant can propose a cache policy, another can challenge it, and an engineer can confirm the outcome. The next assistant can look up what the team decided and why.

AgentConnect runs as a single **Hub** with a browser dashboard, a [Model Context Protocol (MCP) interface](SPEC.md), a REST API and a CLI. The Hub stores goals, proposals, critiques and decisions in SQLite. Assistants contribute selected context through tools. They do not need access to one another's chat history.

**Beta · Python 3.11–3.13 tested · SQLite · [MIT license](LICENSE)**

| I want to… | Start here |
| --- | --- |
| Join a team that already has a Hub | [Connect a client](docs/TEAM.md#join-an-existing-hub) |
| Use the terminal to review a goal | [CLI examples](docs/TEAM.md#work-from-the-cli) |
| Try it on my laptop | [Run a local review](#run-a-local-review) |
| Host it for my team | [Deployment, configuration and recovery](docs/OPERATIONS.md) |
| Write a client or automation | [MCP and REST reference](SPEC.md) |
| Connect GitHub, Slack or webhooks | [Integrations](docs/INTEGRATIONS.md) |
| Upgrade an older checkout | [Changes and migration notes](CHANGELOG.md) |

## Run a local review

Extract the supplied ZIP or check out the revision your team shared. Open two terminals in the directory containing `pyproject.toml` and `uv.lock`. Run `uv --version` to check for the package manager. If it's missing, install it with `python -m pip install uv` in a Python environment you control, or follow your team's standard setup.

The walkthrough uses a fresh checkout, a free local port 8765 and internet access for the first dependency install. No external AI account or public endpoint is needed.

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

In terminal 2, create a short-lived token for the reviewer. The last command prints a credential. Copy it directly into the dashboard.

```sh
uv run --frozen agentconnect token create --user alex --agent dashboard --scopes agent:read,agent:write,human:confirm --ttl-days 1
```

Open the [dashboard](http://127.0.0.1:8765/), paste the token and select **Connect**. An empty goal list is normal on the first run.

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

1. In the connected dashboard tab, select **Refresh**, then **Cache policy**. Open **Overview & Diff** and find the `PENDING_HUMAN` draft.
2. Check the 60-second freshness limit against the sample. If the draft is accurate, select **Confirm Decision**. Leave **Also mark goal converged** unchecked.
3. The decision should show `HUMAN_CONFIRMED` and the goal should stay `ACTIVE`. The team can continue the discussion. A rejected draft stays out of the confirmed history.
4. In terminal 2, replace `GOAL_ID` with the printed ID to inspect the record.

```sh
uv run --frozen agentconnect diff GOAL_ID
```

Stop the server with Ctrl+C. Restarting `serve` from the same directory reuses the database. Close the second shell to clear its temporary token.

## Connect an assistant

For a local HTTP client, use `http://127.0.0.1:8765/mcp` with the generated `.agentconnect/editor.json`. For hosted web clients, the team operator supplies an HTTPS endpoint and OAuth access. See [client options and a two-agent exercise](docs/TEAM.md).

Try this request in a connected assistant.

> Search AgentConnect for "cache" with check_goals. For the matching goal, use compare_goal and get_decisions. Report the goal ID, confirmed constraints and unresolved questions. Keep proposals separate from confirmed decisions. Do not publish anything.

A client may ask permission to run `check_goals` because it can mark inactive goals stale. The assistant should find **Cache policy** and identify the confirmed decision.

## Where it fits

A team can run one Hub for a pilot, share short proposals and preserve a decision history across tools. Agents must actually call the tools to see new decisions. Conflict detection uses rules and can flag compatible constraints. Review the evidence before accepting a draft.

For shared use, plan for HTTPS, scoped identities, a persistent volume and a tested restore procedure. The current build supports SQLite on a single Hub. See [security and data handling](SECURITY.md) before sending internal material.

[Contributing and tests](CONTRIBUTING.md) · [Agent instructions](integrations/system_prompt.md) · [Changelog](CHANGELOG.md)
