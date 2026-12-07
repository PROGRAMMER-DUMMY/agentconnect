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

    def parsed_webhook_urls(self) -> list[str]:
        """Return non-empty webhook URLs configured via comma-separated env value."""
        return [u.strip() for u in self.webhook_urls.split(",") if u.strip()]
