"""Typed configuration for AgentConnect server and CLI."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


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
    secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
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

    webhook_urls: str = ""
    webhook_secret: str = ""
    dashboard_base_url: str = "http://127.0.0.1:8765"
    slack_webhook_url: str = ""
    slack_signing_secret: str = ""
    teams_webhook_url: str = ""
    discord_webhook_url: str = ""
    github_webhook_secret: str = ""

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
