"""Typed configuration and security validation for AgentConnect server and CLI."""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Literal

from pydantic import Field, PrivateAttr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PLACEHOLDER_SECRETS = frozenset(
    {
        "replace-with-32-byte-random-secret-in-production",
        "change-me-in-production-32bytes!!",
        "changeme",
        "secret",
        "dev-secret",
    }
)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or defaults."""

    model_config = SettingsConfigDict(
        env_prefix="AGENTCONNECT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    workspace_id: str = "team-default"
    node_id: str = "hub-local-01"

    storage_backend: Literal["sqlite", "postgres"] = "sqlite"
    sqlite_path: Path = Path(".agentconnect/agentconnect.db")
    postgres_dsn: str | None = None

    auth_mode: Literal["token", "dev"] = "token"
    secret_key: str = ""
    token_issuer: str = "https://agentconnect.local"
    token_audience: str = "agentconnect-mcp"
    require_preflight_token: bool = True
    preflight_ttl_seconds: int = 900

    secret_policy: Literal["redact", "reject"] = "redact"

    goal_ttl_hours: int = 24
    max_critique_rounds: int = 2
    max_response_tokens: int = 800
    similarity_dedup_threshold: float = 0.55

    host: str = "127.0.0.1"
    port: int = 8765
    allowed_hosts: str = ""
    allowed_origins: str = ""
    enable_dns_rebinding_protection: bool | None = None
    max_request_body_bytes: int = 1_048_576
    rate_limit_rpm: int = 120
    log_level: str = "INFO"

    dashboard_base_url: str = "http://127.0.0.1:8765"
    webhook_urls: str = ""
    webhook_secret: str = ""
    slack_webhook_url: str = ""
    slack_signing_secret: str = ""
    slack_allowed_team_id: str = ""
    slack_user_map: str = ""
    teams_webhook_url: str = ""
    discord_webhook_url: str = ""
    github_webhook_secret: str = ""
    github_allowed_repos: str = ""
    allowed_adr_root: Path | None = None

    allow_unsigned_webhooks_in_dev: bool = False
    allow_private_webhooks: bool = False
    webhook_max_attempts: int = 5
    webhook_worker_interval_seconds: float = 2.0

    _ephemeral_secret: bool = PrivateAttr(default=False)

    @model_validator(mode="after")
    def _validate_secret_key(self) -> Settings:
        raw = self.secret_key.strip()
        if not raw:
            self._ephemeral_secret = True
            self.secret_key = secrets.token_urlsafe(32)
            return self

        self._ephemeral_secret = False
        if self.auth_mode == "token":
            low = raw.lower()
            if (
                raw in _PLACEHOLDER_SECRETS
                or low.startswith("change-me-")
                or low.startswith("replace-with-")
            ):
                raise ValueError(
                    "AGENTCONNECT_SECRET_KEY cannot use a placeholder value in token auth mode"
                )
            if len(raw) < 32:
                raise ValueError(
                    "AGENTCONNECT_SECRET_KEY must be at least 32 characters in token auth mode"
                )
        self.secret_key = raw
        return self

    def ensure_persistent_secret(self) -> None:
        """Fail fast when running production token mode without an explicit secret key."""
        if self.auth_mode == "token" and self._ephemeral_secret:
            raise ValueError(
                "AGENTCONNECT_SECRET_KEY must be configured (min 32 characters) when "
                "auth_mode='token'. Run `agentconnect init --write-env` or set it in env."
            )

    def ensure_safe_network_bind(self) -> None:
        """Prevent running unauthenticated dev mode bound to non-loopback interfaces."""
        if self.auth_mode == "dev" and self.host.strip().lower() not in _LOOPBACK_HOSTS:
            raise RuntimeError(
                f"Refusing to bind auth_mode='dev' to non-loopback host '{self.host}'. "
                "Use auth_mode='token' for shared or containerized deployments."
            )

    def parsed_webhook_urls(self) -> list[str]:
        """Return non-empty generic webhook URLs configured via comma-separated env value."""
        return [u.strip() for u in self.webhook_urls.split(",") if u.strip()]

    def all_notification_urls(self) -> list[tuple[str, str]]:
        """Return (kind, url) pairs across generic, Slack, Teams, and Discord sinks."""
        pairs: list[tuple[str, str]] = []
        if self.slack_webhook_url.strip():
            pairs.append(("slack", self.slack_webhook_url.strip()))
        if self.teams_webhook_url.strip():
            pairs.append(("teams", self.teams_webhook_url.strip()))
        if self.discord_webhook_url.strip():
            pairs.append(("discord", self.discord_webhook_url.strip()))
        for url in self.parsed_webhook_urls():
            pairs.append(("auto", url))
        return pairs

    def parsed_allowed_hosts(self) -> list[str]:
        """Return allowed Host headers for MCP DNS rebinding protection."""
        return [h.strip() for h in self.allowed_hosts.split(",") if h.strip()]

    def parsed_allowed_origins(self) -> list[str]:
        """Return allowed Origin headers for MCP DNS rebinding protection."""
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    def parsed_github_allowed_repos(self) -> set[str]:
        """Return lowercase owner/repo allowlist for GitHub webhooks (empty = unconfigured)."""
        return {r.strip().lower() for r in self.github_allowed_repos.split(",") if r.strip()}

    def parsed_slack_user_map(self) -> dict[str, tuple[str, list[str]]]:
        """Parse Slack user_id -> (agentconnect_user_id, groups) mapping from JSON or CSV."""
        raw = self.slack_user_map.strip()
        if not raw:
            return {}
        out: dict[str, tuple[str, list[str]]] = {}
        if raw.startswith("{"):
            loaded = json.loads(raw)
            if not isinstance(loaded, dict):
                raise ValueError("AGENTCONNECT_SLACK_USER_MAP JSON must be an object")
            for k, v in loaded.items():
                if isinstance(v, str):
                    out[str(k)] = (v, [])
                elif isinstance(v, dict):
                    out[str(k)] = (
                        str(v["user_id"]),
                        [str(g) for g in (v.get("groups") or [])],
                    )
            return out
        for pair in raw.split(","):
            if "=" in pair:
                slack_id, mapped = pair.split("=", 1)
                if ":" in mapped:
                    uid, grp_str = mapped.split(":", 1)
                    groups = [g.strip() for g in grp_str.split("|") if g.strip()]
                else:
                    uid, groups = mapped, []
                out[slack_id.strip()] = (uid.strip(), groups)
        return out


# Keep Field imported cleanly for any downstream settings introspection.
_FIELD_MARKER = Field
