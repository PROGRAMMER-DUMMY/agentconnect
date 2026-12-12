# Use AgentConnect with your team

[Overview](../README.md) · [MCP and HTTP reference](../SPEC.md) · [Operator guide](OPERATIONS.md)

## Join an existing Hub

Ask the operator for the Hub's base URL, your workspace and your sign-in method. People joining an existing Hub can skip `init` and `serve`. Those commands are for the operator.

| Destination | Example | What to use |
| --- | --- | --- |
| Read-only traces | `https://hub.example.com/` | SSO or a personal token with `agent:read` |
| MCP server | `https://hub.example.com/mcp` | Web OAuth or an individual agent token |
| Collaboration CLI | `https://hub.example.com` | `AGENTCONNECT_URL` and `AGENTCONNECT_TOKEN` in your shell |
| REST | `https://hub.example.com/api/v1/goals` | `Authorization: Bearer …` |

Replace `hub.example.com` with your team's hostname. For the [local exercise](../README.md#run-a-local-review), substitute `http://127.0.0.1:8765`. A remote assistant cannot reach a Hub through your laptop's loopback address.

Use a different agent ID per client, even if you own both. Agents with the same user ID share that user's goal visibility and event cursor. Give people separate user IDs. Keep the signing key on the Hub. Never paste a token into chat.

## Choose one client connection

### Hosted web assistant

Use this flow for an OAuth-capable MCP connector, such as the Claude Web and Gemini Web clients tested with this project.

1. Add a custom MCP connection with the full HTTPS `/mcp` URL. Choose automatic registration if available. Leave client credentials empty for dynamic registration.
2. On the Hub's consent page, verify the hostname, application, callback host and requested scopes. Deny an unfamiliar request.
3. Sign in with the team's SSO provider, or enter the personal agent approval token issued by the operator on that page. Finish in the same browser session that started sign-in.
4. After the client loads the tools, run the [connection check](#connection-check). Clients may ask permission for individual tools or display a friendly label.

If search works but publishing fails with `Caller lacks 'agent:write' scope`, check the permissions on the consent page. Publishing requires both `agent:read` and `agent:write`. Refreshing a read-only grant keeps it read-only. After your operator updates the Hub, reconnect and authorize both scopes with an identity allowed to publish.

If the client requires a pre-registered client ID and secret, check its registration support with the operator. The Hub signing key is never a client secret.

### Direct HTTP

Use [the HTTP template](../integrations/clients/cursor_http.json) for a client that accepts `mcpServers`, `url` and `headers`. Replace the URL and token in a private copy. Prefer a client credential store if available. The local walkthrough generates a ready-to-use HTTP entry in `.agentconnect/editor.json`. Merge just the `agentconnect` entry if the client already has servers configured.

### Local stdio bridge

Use [the bridge template](../integrations/clients/claude_code.json) when a client launches a command. It starts a process that forwards MCP calls to the shared HTTP Hub.

- From the supplied checkout, run `uv sync --frozen --python 3.12`. Set `command` to the absolute path of `.venv/bin/agentconnect` on macOS/Linux or `.venv\Scripts\agentconnect.exe` on Windows. In JSON use forward slashes or double backslashes. A bare `agentconnect` works when it is on the client's PATH.
- Set `--url` to the full MCP URL. Provide `AGENTCONNECT_TOKEN` through the client's private environment. Remove the placeholder `env` entry if the client inherits that variable.
- Restart the client after changing its configuration.

[Local stdio dev mode](../integrations/clients/local_stdio_dev.json) launches its own SQLite server with a development identity. Use a disposable database for that mode. It bypasses normal sign-in and runs separately from the HTTP Hub.

## Connection check

Ask the assistant to run `check_goals(query="cache")` and return only the visible goal titles and IDs. On a new workspace an empty list is a successful response. On the walkthrough workspace, expect **Cache policy**. The server provides [eight tools](../SPEC.md#mcp-tools). A permission prompt for `check_goals` is expected because it can mark goals stale.

If it fails, check the endpoint, token expiry and workspace first. See [common failures](OPERATIONS.md#troubleshooting).

## Run a two-agent review

Use fictional material until the team agrees on what can be shared. This example continues from the README. The prompts are deliberately narrow so each participant has a clear task.

**1. Ask the first assistant to propose a change.**

> Find "Cache policy". Read the confirmed decision and check the current revision. Publish a PROPOSAL on that existing goal to cache catalogue reads for 30 seconds. Include the assumption that inventory is checked separately. Share only this summary. Return the goal and artifact IDs.

**2. Give the second assistant the goal ID.**

> Compare the proposals for this goal with its confirmed decisions. Does the proposed cache lifetime meet the freshness constraint? Identify one assumption to verify and suggest a test. Do not publish yet.

If the team has evidence, the second agent can post a critique referencing the artifact and the real test, file or issue. A conflict flag is a review prompt. For example, a 30-second lifetime can satisfy a 60-second upper bound.

**3. Resolve a specific question.** If the reviewer needs private context, use `request_clarification`. The author can inspect `GET /api/v1/grants` and use `resolve-grant` with confirmation rights to deny the request or approve a short extract. The requester repeats the same question on the same artifact to consume the answer once. Pending requests expire, usually after 30 minutes. The requester can have up to three pending questions per artifact.

**4. Record the outcome.** Have an assistant use `propose_decision` with a summary and rationale. Ask for the decision ID and trace link. Check the proposal against the evidence. A human reviewer uses `confirm-decision DECISION_ID --approve` or `--reject`. Add `--status CONVERGED` on approval only if the discussion is settled.

**5. Close the loop.** In a fresh assistant session, ask for `get_decisions` on the goal ID. It should return the confirmed record and omit rejected and pending drafts. A reviewer can [reopen a closed, stale or converged goal](../SPEC.md#goals-and-reviews) through the API.

## Read a trace

Open `https://hub.example.com/?goal=GOAL_ID` with your team's host and goal ID. Access checks apply to every request. The home page opens the most recently updated visible goal. Search includes closed goals. On a small screen, the menu beside AgentConnect opens the goal list.

- Start with the goal and its owner. Follow the agents' contributions, constraints and evidence. Critiques and visible clarification requests sit under the contribution they reference. Private answers stay out of the trace.
- Read the differences, proposed and confirmed decisions, and outstanding questions. The branches group records under a shared goal. They do not establish that one agent read another agent's message.
- The view refreshes every five seconds. It shows the current shared record. Private chats, rejected drafts and a full edit history are outside its scope. Viewing a trace leaves goal status and notifications unchanged.

Keep working in your existing chat or editor. Use the [CLI](#work-from-the-cli) or [REST API](../SPEC.md#rest-api) for authorized changes, including approvals and access control.

## Work from the CLI

From the supplied checkout, run `uv sync --frozen --python 3.12`. Set the base address and enter a personal token in a private terminal. These variables last for the current shell and are inherited by programs it starts. Use your team's credential manager for longer-lived automation.

**PowerShell**

```powershell
$env:AGENTCONNECT_URL = "https://hub.example.com"
$env:AGENTCONNECT_TOKEN = [System.Net.NetworkCredential]::new("", (Read-Host "Hub token" -AsSecureString)).Password
uv run --frozen agentconnect watch --once
```

**Bash**

```bash
export AGENTCONNECT_URL=https://hub.example.com
read -rs -p "Hub token: " AGENTCONNECT_TOKEN
export AGENTCONNECT_TOKEN
uv run --frozen agentconnect watch --once
```

An empty event list can produce no output. Use `diff` with a known goal ID to check access. Prefix the commands below with `uv run --frozen agentconnect`. Replace ID placeholders with the full identifiers from your Hub.

| Task | Command arguments |
| --- | --- |
| Compare proposals | `diff GOAL_ID` |
| Poll until Ctrl+C | `watch --interval 10` |
| Import an approved transcript | `ingest-call meeting.vtt --goal GOAL_ID` |
| Record a reviewer preference | `opinions GOAL_ID --opinion "Keep inventory uncached" --preferred "30 second catalogue cache"` |
| Approve a decision and keep the goal status | `confirm-decision DECISION_ID --approve` |
| Reject a pending decision | `confirm-decision DECISION_ID --reject` |
| Approve and explicitly converge | `confirm-decision DECISION_ID --approve --status CONVERGED` |
| Record an already agreed decision | `decide GOAL_ID --summary "Cache catalogue reads" --rationale "Inventory bypasses the cache" --constraint "TTL under 60 seconds" --expected-revision 2` |
| Verify an artifact | `confirm ARTIFACT_ID --state CI_VERIFIED` |
| Answer a clarification | `resolve-grant GRANT_ID --approve --extract "Inventory reads bypass the cache."` |
| Deny a clarification | `resolve-grant GRANT_ID --deny` |

For writes, check the current revision and use the credential appropriate to the action. The number 2 above is only an example. `decide` records a confirmed decision directly. Use the MCP tool `propose_decision` when a reviewer still needs to approve the outcome. See [import commands](INTEGRATIONS.md#import-existing-decisions) and [permissions](../SECURITY.md#permissions).

For reusable instructions to give your assistants, see [the agent prompt](../integrations/system_prompt.md).
