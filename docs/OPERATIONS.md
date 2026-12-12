# Run a team Hub

[Quickstart](../README.md) · [Join a Hub](TEAM.md) · [Security](../SECURITY.md) · [Integrations](INTEGRATIONS.md)

Use a single Hub process with a persistent SQLite database on local storage. Pick one installation below. Running two servers on the same port will fail. Running one from a checkout and another in Compose creates **two separate databases** unless you arrange otherwise.

## Before inviting the team

1. Choose a stable workspace ID, a hostname and an operator responsible for access and backups. The examples use `team-default`. For another workspace, supply the same `--workspace` to **both** `init` and `token create`. Those commands default to `team-default` even when your Hub uses another ID.
2. Keep the signing key, database and backups private. Restrict file access to the service account and approved operators. Use independent secrets and storage for testing and shared deployments.
3. Decide who can confirm decisions, which client origins are needed and whether any data can be forwarded to other services. Keep integrations off until reviewed.
4. Use synthetic data to rehearse a review, denied access and recovery before importing team data.

## Option A — Native process

Use a clean checkout and a dedicated working directory. Run the following once as the Hub operator.

```sh
uv sync --frozen --python 3.12
uv run --frozen agentconnect init --user alex --agent editor --workspace team-default --client cursor --write-env --out .agentconnect/editor.json
uv run --frozen agentconnect doctor --json
uv run --frozen agentconnect serve --transport http
```

`init` generates a private agent credential and creates `.env` only if the file is absent. If `.env` already exists, review it before startup. `doctor` opens the configured store and reports local settings and outbox state. Run it under the same account and working directory as the Hub. It does not probe a remote URL.

The native bind defaults to `127.0.0.1:8765`. If the port is occupied, use `--port 8875` and update client URLs, `AGENTCONNECT_DASHBOARD_BASE_URL` and any public routing accordingly. For a managed process, run the installed `agentconnect serve` from this directory with the same environment and restart it after configuration changes.

## Option B — Docker Compose

Use a Docker Engine with Compose support for optional `env_file` entries. The checked-in [Compose file](../docker-compose.yml) publishes port 8765 on all host interfaces. Restrict inbound traffic before starting it on a shared network. For a same-host reverse proxy, change the port mapping in your deployment copy to `"127.0.0.1:8765:8765"`.

Create `.env` once. If you already ran `init --write-env`, reuse its file for the same installation. Otherwise run the following from a fresh checkout with Python 3 available. It creates a new file exclusively and prints no secret. Use `python3` if required by your system.

```sh
python -c "import secrets; f=open('.env','x',encoding='utf-8'); f.write('AGENTCONNECT_SECRET_KEY='+secrets.token_urlsafe(32)+'\n'); f.close()"
```

Review the settings below, then start the service.

```sh
docker compose config --quiet
docker compose up -d --build --wait agentconnect
docker compose ps
docker compose exec -T agentconnect agentconnect doctor --json
```

The process runs as UID 10001. Its database is `/data/agentconnect.db` in the Compose volume `agentconnect_data`. Keep the container listener on `0.0.0.0:8765`. Bind restrictions belong on the **host port mapping**. The health check uses `127.0.0.1` inside the container, so keep loopback in the allowed hosts.

Run local administrative commands inside the service so they see the container's database and settings. For example, to issue a trace viewer token in a private terminal, run

```sh
docker compose exec -T agentconnect agentconnect token create --workspace team-default --user alex --agent dashboard --scopes agent:read --ttl-days 1
```

`docker compose stop agentconnect` stops the server. `docker compose down` preserves named volumes. **Do not use `down --volumes` for a Hub you intend to keep.** Recreate the container with `docker compose up -d --build --wait agentconnect` after changing its environment or source.

## HTTPS and routing

For hosted assistants, publish one stable HTTPS origin at the domain root. Point a trusted proxy at the internal listener. Preserve the external host, forward the original scheme and client address, and allow streaming responses on `/mcp`. Route the dashboard, API, OAuth and discovery paths on the same origin.

For example, a **native Hub with a same-machine proxy** can add the following to its private `.env`. Replace the sample domain. Keep only client origins your team uses.

```dotenv
AGENTCONNECT_PUBLIC_URL=https://hub.example.com
AGENTCONNECT_DASHBOARD_BASE_URL=https://hub.example.com
AGENTCONNECT_ALLOWED_HOSTS=hub.example.com,127.0.0.1,127.0.0.1:*,localhost,localhost:*
AGENTCONNECT_ALLOWED_ORIGINS=https://hub.example.com,https://claude.ai,https://gemini.google.com
AGENTCONNECT_TRUST_PROXY_HEADERS=true
AGENTCONNECT_FORWARDED_ALLOW_IPS=127.0.0.1,::1
AGENTCONNECT_METRICS_PUBLIC=false
```

- Use the **origin** for `PUBLIC_URL` and append `/mcp` only in client configuration. The Hub uses the public origin for discovery and sign-in redirects. The public URL setting does not set up TLS or DNS.
- Set explicit hosts and origins when binding to all interfaces. In Docker, determine the immediate proxy address as seen **inside the container**. Trust only that peer or a dedicated, restricted proxy subnet. The default trusts loopback. Wildcards and zero-prefix networks are rejected for forwarded peers.
- Configure the proxy to sanitize forwarding headers and deny direct access to the internal listener. Restrict `/metrics` at the edge. Direct loopback requests can read metrics without credentials. Test the unauthenticated response from outside.
- For a named tunnel, configure `AGENTCONNECT_TUNNEL_TOKEN`, the public origin, and route the tunnel to `http://agentconnect:8765` on the Compose network. Start it with `docker compose --profile tunnel up -d`. Keep the origin port private.
- For a temporary native demonstration, install `cloudflared` and run `uv run --frozen agentconnect tunnel --user alex --ttl-days 1` **instead of** `serve`. This starts the Hub and tunnel and prints an approval credential. Use disposable data. A temporary address can change on restart and break existing connectors.

## Issue access

Run these native examples from the Hub directory in a private terminal. Each prints a bearer token. For Docker, replace `uv run --frozen` with `docker compose exec -T agentconnect`.

```sh
uv run --frozen agentconnect token create --workspace team-default --user alex --agent editor --groups platform --scopes agent:read,agent:write --ttl-days 7
uv run --frozen agentconnect token create --workspace team-default --user alex --agent reviewer --groups platform --scopes agent:read,human:confirm --ttl-days 7
uv run --frozen agentconnect token create --workspace team-default --user jordan --agent observer --scopes agent:read --ttl-days 7
```

Send each recipient only their own credential through an approved private channel. Give them the base URL, the MCP URL and [the team guide](TEAM.md). CLI token lifetime defaults to 30 days and accepts 1–90. See [revocation and rotation](../SECURITY.md#revocation-and-rotation) for offboarding.

## Configuration

Use [the settings template](../.env.example) as a reference. `init` produces a minimal working file. The template leaves the signing key empty on purpose. Environment variables override matching `.env` settings. Explicit CLI parameters can override both. Paths are relative to the working directory. Use the full `AGENTCONNECT_` prefix for each suffix below.

| Setting suffix | Default | Purpose |
| --- | --- | --- |
| `WORKSPACE_ID` / `NODE_ID` | `team-default` / `hub-local-01` | Workspace and node identity |
| `SQLITE_PATH` | `./.agentconnect/agentconnect.db` | Native SQLite file. Compose sets `/data/agentconnect.db`. |
| `AUTH_MODE` / `SECRET_KEY` | `token` / unset | HTTP token mode requires a persistent non-placeholder key of at least 32 characters. |
| `HOST` / `PORT` | `127.0.0.1` / `8765` | Native listener |
| `OAUTH_ENABLED` | `true` | OAuth discovery, registration and authorization in token mode |
| `OAUTH_ACCESS_TOKEN_TTL_SECONDS` / `OAUTH_REFRESH_TOKEN_TTL_SECONDS` | `3600` / `2592000` | OAuth credential lifetimes |
| `REQUIRE_PREFLIGHT_TOKEN` / `PREFLIGHT_TTL_SECONDS` | `true` / `900` | Require a caller-bound search token before publishing |
| `GOAL_TTL_HOURS` | `24` | Inactivity window before a goal becomes stale |
| `MAX_CRITIQUE_ROUNDS` | `2` | Open rounds before human escalation |
| `MAX_RESPONSE_TOKENS` | `800` | Approximate search response budget |
| `SECRET_POLICY` | `redact` | Use `reject` to refuse flagged text instead |
| `MAX_REQUEST_BODY_BYTES` / `RATE_LIMIT_RPM` | `1048576` / `120` | Body limit and base per-client rate limit. Some routes use different limits. |
| `LOG_LEVEL` / `METRICS_PUBLIC` | `INFO` / `false` | Logging and external metric access |

## Verify the deployment

Run these checks first against loopback, then against the actual public URL from another network. Substitute the real hostname.

```sh
curl -fsS https://hub.example.com/healthz
curl -fsS https://hub.example.com/readyz
curl -fsS https://hub.example.com/.well-known/oauth-authorization-server
curl -fsS https://hub.example.com/.well-known/oauth-protected-resource
```

On Windows PowerShell, use `curl.exe`. Expect `ok`, `ready`, the exact public issuer and the public resource ending in `/mcp`. Readiness checks the database. It does not validate your identity provider or client configuration.

| Acceptance check | Expected result |
| --- | --- |
| Anonymous `GET /api/v1/goals` and public `GET /metrics` | Both return 401 in token mode |
| Signed-in viewer opens `/` | A visible goal trace opens automatically when one exists |
| Agent connects to `/mcp` | Eight tools and a successful `check_goals` |
| Agent attempts reviewer action | Denied without `human:confirm` |
| Second user searches for an owner's private goal | Absent from search and denied on direct access |
| Restart using the same database and key | Sample goal and confirmed history remain accessible |

## Backup and recovery

SQLite uses write-ahead logging. A copy of the main database file can miss committed changes in the WAL. Use SQLite's backup API. The following native command creates a new snapshot in the current directory, checks it and refuses to overwrite an existing file. Run it with the actual database path. Use a fresh destination name each time.

```sh
uv run --frozen python -c "import sqlite3, pathlib; src=sqlite3.connect('file:.agentconnect/agentconnect.db?mode=ro',uri=True); p=pathlib.Path('snapshot.db'); p.touch(exist_ok=False); dst=sqlite3.connect(p); src.backup(dst); print(dst.execute('PRAGMA integrity_check').fetchone()[0]); dst.close(); src.close()"
```

For Compose, run the backup inside the container and copy it to a new private backup location on the host before recreating the service. Use a unique filename on both sides. Check that the host destination is unused before running `cp`.

```sh
docker compose exec -T agentconnect python -c "import sqlite3, pathlib; src=sqlite3.connect('file:/data/agentconnect.db?mode=ro',uri=True); p=pathlib.Path('/tmp/snapshot.db'); p.touch(exist_ok=False); dst=sqlite3.connect(p); src.backup(dst); print(dst.execute('PRAGMA integrity_check').fetchone()[0]); dst.close(); src.close()"
docker compose cp agentconnect:/tmp/snapshot.db ./snapshot.db
```

Require `ok` from the integrity check. Protect the snapshot as sensitive data, transfer it to approved backup storage and keep configuration and signing keys separately. Choose a backup frequency based on how much decision history the team can afford to lose.

**Rehearse recovery** in an isolated checkout or a fresh volume. Keep the original database and its WAL files together and untouched. Disable tunnels and notifications during the drill. Follow the native setup in a fresh checkout to create a test signing key with the original workspace ID. Copy the snapshot into that checkout as `recovered.db`. Start this server in place of the normal `serve` command and issue a temporary reviewer token with the test key.

```sh
uv run --frozen agentconnect serve --host 127.0.0.1 --port 8875 --sqlite-path ./recovered.db
```

Here `recovered.db` must already contain the copied snapshot. Otherwise SQLite will create an empty database. Verify a known goal and a confirmed decision at `http://127.0.0.1:8875/`. Check the ACL separately through `GET /api/v1/goals/{goal_id}/diff`. For a real cutover, stop writes, preserve the prior volume, restore the intended configuration, and reconcile credentials and revocations made since the snapshot before reopening access. A rollback can also replay notifications.

The HTTP worker checks for stale goals about once per minute and runs periodic cleanup. Events, including unsent events, old read cursors and idempotency keys age out after 14 days. Audit records age out after 90 days. Goal history has a separate lifecycle. Export records earlier if the team requires longer retention.

## Troubleshooting

| Symptom | First check |
| --- | --- |
| Startup refuses the signing key | `init --write-env` leaves an existing file untouched. Check the working directory, a blank key, a placeholder or a conflicting environment variable. |
| The dashboard is empty | Check the identity, workspace, search term and actual SQLite path. Compare `doctor --json` on the host and inside Compose. |
| The client gets 401 or 403 | Check expiry, revocation and issuer, then scopes, workspace, groups and goal access. A client token normally lacks confirmation rights. |
| Invalid host or origin | Include the public hostname, required port and browser origins in the allowlists. Retain loopback for health checks. |
| OAuth returns to localhost | Check `PUBLIC_URL`, discovery metadata and the proxy. Reconnect clients that cached the old address. |
| A write reports a revision conflict | Re-read the goal, reconcile changes and send its current revision. |
| An agent cannot publish | Run `check_goals` again as that same user and agent. Verify both read and write scopes. |
| SSO fails on callback | Check the exact callback URL, allowlist, verified identity and the original browser session. |
| Readiness returns 503 | Check the mounted path, free space, permissions and service logs. The container must be able to write SQLite sidecar files. |
