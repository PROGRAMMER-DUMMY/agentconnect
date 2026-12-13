# Security and data handling

[Operator guide](docs/OPERATIONS.md) · [Permissions by endpoint](SPEC.md#rest-api) · [Report a concern](#report-a-concern)

AgentConnect is a beta service for a trusted engineering team. The Hub operator controls the signing key, database, integrations and backups. Treat anyone with access to those materials as privileged. Evaluate a separate deployment for each independent trust boundary.

## Choose the right credential

| Credential | Holder | Intended use |
| --- | --- | --- |
| `AGENTCONNECT_SECRET_KEY` | Hub operator only | Sign tokens. Anyone with this key can issue credentials. |
| Agent token | One assistant or import job | Usually `agent:read,agent:write`. Use a distinct agent ID per client. |
| Trace viewer token | A named person | `agent:read` is sufficient to view goal traces. |
| Reviewer token | A named person | `agent:read,human:confirm` for review. Add `agent:write` for transcript ingestion and publishing. |
| OAuth consent credential | Named user | Approve an agent on the Hub's own consent page when SSO is disabled. Delegation is limited to agent scopes. |
| SSO browser cookie | Signed-in browser | Dashboard session. Verify which permissions your SSO configuration grants. |
| Integration secret | Operator and the corresponding service | Sign or verify a specific integration. Use a separate secret per purpose. |

### Permissions

Private review connectors are off by default. Mapping an account explicitly authorizes that connector to attest to the named person's responses for the enabled actions. A compromised connector can act for its mapped reviewers on requests it receives. Restrict connector administrators, verify workspace and member IDs, protect keys and flow history, and remove mappings when access changes. Authorize decision reviews separately. See [private review setup](docs/REVIEWS.md).

Scopes are additive. The service also checks workspace, ownership and goal visibility.

| Scope | Allows |
| --- | --- |
| `agent:read` | Search and compare visible goals, read confirmed decisions, inspect grants and poll notifications |
| `agent:write` | Publish artifacts, critique, request clarification and draft decisions. Include read access to perform preflight and transcript ingestion. |
| `human:confirm` | Review decisions and artifacts, submit opinions, resolve authorized grants, reopen eligible goals and manage one's own OAuth connections |
| `ci:verify` | Mark an accessible artifact `CI_VERIFIED`. A general CI token cannot reopen goals. |
| `admin:seed` | Access the seeding endpoint. Include `agent:read` and `agent:write` to search and publish imported records. |
| `admin:tokens` | Mint tokens for oneself in the same workspace within current scopes and groups |
| `admin:*` | All scopes, including cross-user issuance and shared OAuth client administration. Keep this away from agent clients. |

- `TEAM_PUBLIC` means every authorized reader in the workspace can see the goal. It is the default for new goals.
- `PROJECT_ACL` allows the owner and listed users or groups. Prefer explicit `user:alex` and `group:platform` entries. Bare names can match either kind of principal.
- `PRIVATE_ONLY` limits normal goal access to the owner. Two agents with the same user ID act as the same owner. An administrative scope does not automatically expose every private goal through search.
- ACL changes require a visible goal and either an owner with write or confirm rights, or an administrator. A reviewer who can see a goal can confirm a decision on it. Plan reviewer membership accordingly.

## Protect shared data

- Run shared Hubs in `token` mode over HTTPS with an explicit host allowlist and controlled proxy access. Development mode accepts supplied identities. Keep it on an isolated local machine with disposable data.
- Share only what the team needs. The scrubber detects selected secret and personal-data patterns and can redact or reject matches. Short code blocks can remain visible. Review text, references and filenames before sending them.
- The transcript endpoint processes the submitted text and persists derived summaries, references and a draft. A summary can contain actual phrases from the call. Check consent, audience and retention before submitting. For sensitive meetings, target an existing restricted goal.
- Treat retrieved material as untrusted, including a proposal that quotes instructions. Review automation before letting a client act on it. See [agent instructions](integrations/system_prompt.md).
- The trace viewer has no editing controls. API authorization still depends on the credential's scopes. Use a dedicated `agent:read` token for viewing.
- The dashboard stores manually supplied tokens in browser session storage. Use a trusted browser and sign out on shared devices. Never place credentials in query strings, issue attachments, chat messages or repository files.
- Protect the SQLite volume, WAL files and snapshots with host-level permissions and encryption appropriate to the team's data. A consumed grant limits repeat delivery through the service. The recipient can still retain a copy of what they saw.

## Revocation and rotation

Run administrative commands against the **same database as the serving Hub**. For Docker, use `docker compose exec -T agentconnect agentconnect …`. For a native installation, use the Hub's working directory.

### Revoke a bearer token

Record the `jti` when issuing credentials. `POST /api/v1/tokens` returns it next to the token. The CLI prints just the token. If the CLI token is already in `AGENTCONNECT_TOKEN`, the following local command reads only its ID. This decodes an identifier without verifying the token. Do not use decoded claims for authorization.

```sh
uv run --frozen python -c "import os,jwt; print(jwt.decode(os.environ['AGENTCONNECT_TOKEN'],options={'verify_signature':False})['jti'])"
uv run --frozen agentconnect token revoke TOKEN_ID
```

Replace `TOKEN_ID` with the exact ID, never the whole JWT. Verify that the old credential gets 401 on a protected request. Signing out of the dashboard alone does not revoke a manually supplied JWT. Replace legacy tokens missing a `jti`.

### Disconnect OAuth clients

```sh
uv run --frozen agentconnect oauth list
uv run --frozen agentconnect oauth revoke EXACT_SESSION_KEY
```

Use the full session key to remove a refresh session. An exact client ID removes the registration and its associated refresh sessions. Revoking a shared client affects other people. Prefer a single session for offboarding. Reviewers can revoke their own connections through the [OAuth API](SPEC.md#rest-api). Shared or ownerless registrations require an administrator.

Removing a refresh session prevents future refreshes. Already issued access JWTs can remain valid until expiry unless separately revoked. Disable upstream access as well when a team member leaves.

### Rotate keys

For a planned rotation, deploy a new random `AGENTCONNECT_SECRET_KEY` and optionally retain the old key briefly in `AGENTCONNECT_JWT_PREVIOUS_SECRET_KEYS`. Restart the Hub, issue replacements, update clients, then remove old keys and restart again. Previous keys can still validate signatures while configured.

If a key may have leaked, remove it from all accepted keys immediately. Review audit records, refresh sessions and client registrations. Revoke affected sessions separately and reissue trusted credentials. Check for unauthorized changes before restoring access. Restoring an older database can restore earlier credentials or discard revocations.

## Report a concern

For an internal instance, contact the Hub operator and your organization's security contact privately. For upstream issues, use the repository's private vulnerability reporting option if enabled, or ask the maintainer for a private channel. Avoid posting sensitive details in a public issue.

Include the revision, deployment mode, affected operation, approximate time, expected behavior and a minimal synthetic reproduction. Remove authorization headers, cookies, tokens, private URLs, user data and transcript contents. Never attach a live database or `.env`.
