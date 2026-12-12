# Contributing to AgentConnect

[User guide](README.md) · [Interface reference](SPEC.md) · [Security reporting](SECURITY.md#report-a-concern)

## Makefile targets

Run `make help` in the repository root for the command list. GNU Make is optional. Each target runs `uv` against the lockfile. Python 3.12 is the default. For example, `make test PYTHON_VERSION=3.11` selects Python 3.11.

| Target | Result |
| --- | --- |
| `make demo` | Start an isolated, in-memory [trace demo](README.md#try-the-dashboard-in-one-command). No setup step is needed. |
| `make setup` | Sync the local virtual environment with the development dependencies. |
| `make serve` | Start the HTTP Hub with your actual settings. [Initialize the signing key](README.md#run-a-local-review) first. |
| `make doctor` | Report the local store, configuration and outbox state. This opens the configured database. |
| `make test` | Run pytest and show optional skips. |
| `make check` | Run Ruff formatting checks, linting, mypy and the test suite. |
| `make test-browser` | Run the dashboard browser regression with temporary Playwright dependencies. Install Chromium first as described below. |

## Set up a checkout

Use `uv` with Python 3.11, 3.12 or 3.13. Start with a fresh copy and synthetic data. Run from the repository root.

```sh
uv sync --frozen --extra dev --python 3.12
uv run --frozen --extra dev pytest -q -rs
```

Tests create temporary stores and start local HTTP servers. Keep production credentials, webhook targets and public tunnels out of the test environment. The local suite skips the browser test if Playwright is missing. CI runs it separately on Python 3.12. To run it locally with a temporary test dependency, use

```sh
uv run --frozen --extra dev --with playwright==1.61.0 python -m playwright install chromium
uv run --frozen --extra dev --with playwright==1.61.0 python -m pytest -q tests/test_oauth_and_web.py::test_dashboard_read_only_trace
```

Chromium must be installed for the account running the test. The first command may download the browser. Check the test summary for skipped cases before reporting results.

## How a request travels

1. [MCP tools](src/agentconnect/server/mcp_app.py) and [HTTP routes](src/agentconnect/server/routes.py) authenticate a caller and turn inputs into typed requests.
2. [The service](src/agentconnect/core/service.py) checks visibility, permissions, revisions and preflight rules. [Models](src/agentconnect/models.py) define shared data limits. [The comparison engine](src/agentconnect/core/diff.py) identifies potential tensions for review.
3. [SQLite storage](src/agentconnect/storage/sqlite_store.py) applies writes and maintains revisions, audit records, grants, OAuth records and the event outbox. [The worker](src/agentconnect/core/webhooks.py) handles delivery and periodic maintenance.
4. [The dashboard](src/agentconnect/server/dashboard.js) and [CLI](src/agentconnect/cli/main.py) consume HTTP responses. Operator commands also work directly with local settings and storage.

For a change to permissions or record shape, inspect both transport adapters and the clients that render the result. Keep shared rules in the service. Test at the lowest layer that reproduces the behavior and at the public boundary when the response or authorization changes.

## Pick a focused test

| Change | Relevant tests |
| --- | --- |
| OAuth, SSO, dashboard and REST | [test_oauth_and_web.py](tests/test_oauth_and_web.py) |
| MCP transport, CLI and bridge | [test_mcp_http_e2e.py](tests/test_mcp_http_e2e.py) |
| Workflow, comparison and grants | [test_multi_agent_workflow.py](tests/test_multi_agent_workflow.py), [test_concurrency_and_state.py](tests/test_concurrency_and_state.py) |
| Transcript parsing and notifications | [test_platform_integrations.py](tests/test_platform_integrations.py), [test_seeders_and_webhooks.py](tests/test_seeders_and_webhooks.py) |
| Input handling and hardening | [test_scrubber_and_security.py](tests/test_scrubber_and_security.py), [test_hardening.py](tests/test_hardening.py) |

For a local demonstration with two simulated users, start an isolated token-mode Hub as in the [quickstart](README.md#run-a-local-review). From the same directory run `uv run --frozen python examples/live_demo.py`. It uses the local signing key, writes sample goals and prints live test tokens. Keep that output private. Use the README walkthrough for shared demonstrations.

## Before submitting a change

Run the checks used by [CI](.github/workflows/ci.yml).

```sh
uv run --frozen --extra dev ruff format --check src tests examples
uv run --frozen --extra dev ruff check src tests examples
uv run --frozen --extra dev mypy src examples
uv run --frozen --extra dev pytest -v --cov=agentconnect --cov-report=term-missing
```

When editing the dashboard, also run `node --check src/agentconnect/server/dashboard.js` with Node.js installed, then exercise the relevant workflow with two identities. Cover narrow screens, keyboard navigation and live updates. Check that viewing the trace sends only GET requests and that losing access clears the trace.

In your change description, include the problem, user-visible behavior, verification performed and any migration steps. Update [the changelog](CHANGELOG.md), [API examples](SPEC.md) and [configuration template](.env.example) when their behavior changes. Avoid committing local credentials, generated client files, databases and screenshots of private work.
