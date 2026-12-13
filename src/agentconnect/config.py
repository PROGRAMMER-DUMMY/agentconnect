"""Typed configuration and security validation for AgentConnect server and CLI."""

from __future__ import annotations

import json
import re
import secrets
from ipaddress import ip_network
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field, PrivateAttr, SecretStr, field_validator, model_validator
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


def _validate_http_url(raw_url: str, field_name: str) -> str:
    raw = raw_url.strip().rstrip("/")
    if not raw:
        return ""
    parsed = urlparse(raw)
    hostname = (parsed.hostname or "").lower()
    if (
        parsed.scheme not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            f"{field_name} must be an http(s) URL without credentials, query, or fragment"
        )
    if parsed.scheme == "http" and hostname not in _LOOPBACK_HOSTS:
        raise ValueError(f"{field_name} must use https:// for non-loopback hosts")
    return raw


def _split_csv_lower(raw: str) -> set[str]:
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


class ReviewConnector(BaseModel, extra="forbid", hide_input_in_errors=True):
    kind: Literal["slack", "teams", "generic"]
    users: dict[str, str] = Field(min_length=1)
    secret: SecretStr
    url: SecretStr = SecretStr("")
    clarifications: bool = True
    decisions: bool = False


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or defaults."""

    model_config = SettingsConfigDict(
        env_prefix="AGENTCONNECT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
    )

    workspace_id: str = "team-default"
    node_id: str = "hub-local-01"

    storage_backend: Literal["sqlite"] = "sqlite"
    sqlite_path: Path = Path(".agentconnect/agentconnect.db")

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
    public_url: str = ""
    tunnel_token: str = ""
    oauth_enabled: bool = True
    oauth_access_token_ttl_seconds: int = 3600
    oauth_refresh_token_ttl_seconds: int = 86400 * 30
    mcp_session_idle_timeout_seconds: float = Field(default=60.0, gt=0.0)
    validate_token_resource: bool = False
    jwt_key_id: str = "ac-k1"
    jwt_previous_secret_keys: str = ""
    jwt_public_key_pem: str = ""
    sso_provider: Literal["", "github", "google", "oidc"] = ""
    sso_client_id: str = ""
    sso_client_secret: str = ""
    sso_issuer_url: str = ""
    sso_authorize_url: str = ""
    sso_token_url: str = ""
    sso_userinfo_url: str = ""
    sso_allowed_users: str = ""
    sso_allowed_domains: str = ""
    sso_allow_any_user: bool = False
    sso_allow_token_fallback: bool = False
    sso_default_groups: str = ""
    sso_enable_dashboard_cookie: bool = True
    sso_dashboard_grant_human_confirm: bool = True
    trust_proxy_headers: bool = True
    forwarded_allow_ips: str = "127.0.0.1,::1"
    metrics_public: bool = False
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
    review_connectors: dict[str, ReviewConnector] = Field(default_factory=dict, repr=False)
    meeting_speaker_map: str = ""
    teams_webhook_url: str = ""
    discord_webhook_url: str = ""
    github_webhook_secret: str = ""
    github_allowed_repos: str = ""
    github_goal_label: str = "agentconnect"
    allowed_adr_root: Path | None = None

    allow_unsigned_webhooks_in_dev: bool = False
    allow_private_webhooks: bool = False
    webhook_max_attempts: int = 5
    webhook_worker_interval_seconds: float = 2.0

    _ephemeral_secret: bool = PrivateAttr(default=False)

    @model_validator(mode="after")
    def _validate_reviews(self) -> Settings:
        assigned: set[str] = set()
        keys = {
            self.secret_key.strip(),
            self.webhook_secret,
            self.slack_signing_secret.strip(),
            self.github_webhook_secret,
            *self.parsed_previous_secret_keys(),
        }
        for name, connector in self.review_connectors.items():
            if self.auth_mode != "token" or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name):
                raise ValueError("Review connectors require token mode and a short lowercase name")
            if not connector.clarifications and not connector.decisions:
                raise ValueError("Enable at least one review action")
            secret = connector.secret.get_secret_value()
            url = connector.url.get_secret_value()
            if (
                secret in keys
                or not secret.isascii()
                or not secret.isprintable()
                or " " in secret
                or "replace_with_" in secret.lower()
            ):
                raise ValueError("Use a distinct private credential for each review connector")
            keys.add(secret)
            if connector.kind == "slack":
                if (
                    name != "slack"
                    or url
                    or not secret.startswith("xoxb-")
                    or not re.fullmatch(r"T[A-Z0-9]+", self.slack_allowed_team_id)
                    or not self.slack_signing_secret.strip()
                ):
                    raise ValueError(
                        "Slack reviews require slack, a bot token, team ID and signing secret"
                    )
            else:
                parsed = urlparse(url)
                if (
                    name == "slack"
                    or len(secret) < 32
                    or secret.lower() in _PLACEHOLDER_SECRETS
                    or any(url == target for _, target in self.all_notification_urls())
                    or not parsed.hostname
                    or parsed.username is not None
                    or parsed.fragment
                    or (
                        parsed.scheme != "https"
                        and not (
                            self.allow_private_webhooks
                            and parsed.scheme == "http"
                            and parsed.hostname in _LOOPBACK_HOSTS
                        )
                    )
                ):
                    raise ValueError("Use a private HTTPS review URL and a 32+ character secret")
            recipients: set[str] = set()
            for user, external in connector.users.items():
                if user in assigned or not re.fullmatch(r"[a-zA-Z0-9._@+-]{1,64}", user):
                    raise ValueError("Assign each Hub reviewer to exactly one connector")
                assigned.add(user)
                if connector.kind == "slack":
                    if not re.fullmatch(r"[UW][A-Z0-9]+", external):
                        raise ValueError("Slack reviews require a member ID")
                    mapping = self.parsed_slack_user_map().get(external)
                    if mapping and mapping[0] != user:
                        raise ValueError("Conflicting Slack review identity")
                if connector.kind == "teams":
                    if not re.fullmatch(r"[^\s@,;]+@[^\s@,;]+", external):
                        raise ValueError("Teams reviews require one work email per reviewer")
                    external = external.casefold()
                if (
                    not external.strip()
                    or external != external.strip()
                    or len(external) > 256
                    or external in recipients
                ):
                    raise ValueError("Each review recipient must be unique within its connector")
                recipients.add(external)
        return self

    @field_validator("forwarded_allow_ips")
    @classmethod
    def _validate_forwarded_allow_ips(cls, value: str) -> str:
        for peer in _split_csv_lower(value):
            if peer == "*" or ip_network(peer).prefixlen == 0:
                raise ValueError("Trusted proxies must be specific IP addresses or networks")
        return value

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

    def validate_public_url(self) -> Settings:
        """Normalize and validate AGENTCONNECT_PUBLIC_URL and SSO URLs."""
        self.public_url = _validate_http_url(self.public_url, "AGENTCONNECT_PUBLIC_URL")
        self.sso_issuer_url = _validate_http_url(self.sso_issuer_url, "AGENTCONNECT_SSO_ISSUER_URL")
        self.sso_authorize_url = _validate_http_url(
            self.sso_authorize_url, "AGENTCONNECT_SSO_AUTHORIZE_URL"
        )
        self.sso_token_url = _validate_http_url(self.sso_token_url, "AGENTCONNECT_SSO_TOKEN_URL")
        self.sso_userinfo_url = _validate_http_url(
            self.sso_userinfo_url, "AGENTCONNECT_SSO_USERINFO_URL"
        )
        if self.sso_provider:
            if not self.sso_client_id.strip() or not self.sso_client_secret.strip():
                raise ValueError(
                    "AGENTCONNECT_SSO_CLIENT_ID and AGENTCONNECT_SSO_CLIENT_SECRET "
                    "are required when AGENTCONNECT_SSO_PROVIDER is set"
                )
            if self.sso_provider == "oidc" and not (
                self.sso_issuer_url
                or (self.sso_authorize_url and self.sso_token_url and self.sso_userinfo_url)
            ):
                raise ValueError(
                    "Generic OIDC SSO requires AGENTCONNECT_SSO_ISSUER_URL or explicit "
                    "authorize/token/userinfo URLs"
                )
        return self

    @model_validator(mode="after")
    def _validate_public_url(self) -> Settings:
        return self.validate_public_url()

    @property
    def persistent_secret_configured(self) -> bool:
        return not self._ephemeral_secret

    def ensure_persistent_secret(self) -> None:
        """Fail fast when running production token mode without an explicit secret key."""
        if self.auth_mode == "token" and self._ephemeral_secret:
            raise ValueError(
                "AGENTCONNECT_SECRET_KEY must be configured (min 32 characters) when "
                "auth_mode='token'. Run `agentconnect init --write-env` or set it in env."
            )

    def ensure_safe_network_bind(self) -> None:
        """Prevent running unauthenticated dev mode bound or exposed outside loopback."""
        if self.auth_mode == "dev" and self.host.strip().lower() not in _LOOPBACK_HOSTS:
            raise RuntimeError(
                f"Refusing to bind auth_mode='dev' to non-loopback host '{self.host}'. "
                "Use auth_mode='token' for shared or containerized deployments."
            )
        if self.auth_mode == "dev" and self.public_url:
            pub_host = (urlparse(self.public_url).hostname or "").lower()
            if pub_host not in _LOOPBACK_HOSTS:
                raise RuntimeError(
                    f"Refusing to expose auth_mode='dev' via public URL '{self.public_url}'. "
                    "Use auth_mode='token' for remote or tunneled access."
                )

    def effective_public_base_url(self) -> str:
        """Return canonical public base URL (no trailing slash) for OAuth discovery and links."""
        if self.public_url:
            return self.public_url.rstrip("/")
        raw_host = self.host.strip()
        connect_host = "127.0.0.1" if raw_host in {"0.0.0.0", "::", ""} else raw_host
        if ":" in connect_host and not connect_host.startswith("["):
            connect_host = f"[{connect_host}]"
        return f"http://{connect_host}:{self.port}"

    def effective_dashboard_base_url(self) -> str:
        """Return external dashboard URL, preferring public_url over loopback default."""
        if self.public_url and self.dashboard_base_url.rstrip("/") == "http://127.0.0.1:8765":
            return self.public_url.rstrip("/")
        return self.dashboard_base_url.rstrip("/")

    def is_public_https(self) -> bool:
        """Return True when the effective external base URL uses HTTPS."""
        return self.effective_public_base_url().startswith("https://")

    def parsed_webhook_urls(self) -> list[str]:
        """Return non-empty generic webhook URLs configured via comma-separated env value."""
        return [u.strip() for u in self.webhook_urls.split(",") if u.strip()]

    def channel_status(self) -> dict[str, object]:
        return {
            "slack_outbound": bool(self.slack_webhook_url.strip()),
            "slack_inbound": bool(self.slack_signing_secret.strip()),
            "teams_outbound": bool(self.teams_webhook_url.strip()),
            "discord_outbound": bool(self.discord_webhook_url.strip()),
            "github_inbound": bool(self.github_webhook_secret.strip()),
            "generic_webhooks_count": len(self.parsed_webhook_urls()),
            "private_reviews": [
                {"kind": c.kind, "clarifications": c.clarifications, "decisions": c.decisions}
                for c in self.review_connectors.values()
            ],
        }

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
        return _split_csv_lower(self.github_allowed_repos)

    def is_sso_enabled(self) -> bool:
        """Return True when OAuth browser SSO is configured."""
        return bool(
            self.oauth_enabled
            and self.sso_provider
            and self.sso_client_id.strip()
            and self.sso_client_secret.strip()
        )

    def parsed_sso_allowed_users(self) -> set[str]:
        """Return lowercase allowed usernames/emails for browser SSO login."""
        return _split_csv_lower(self.sso_allowed_users)

    def parsed_sso_allowed_domains(self) -> set[str]:
        """Return lowercase allowed verified email domains for browser SSO login."""
        return {d.lstrip("@") for d in _split_csv_lower(self.sso_allowed_domains)}

    def parsed_sso_default_groups(self) -> list[str]:
        """Return default AgentConnect groups assigned to SSO-authenticated users."""
        return [g.strip() for g in self.sso_default_groups.split(",") if g.strip()]

    def parsed_previous_secret_keys(self) -> list[str]:
        """Return rotated previous HS256 verification keys (>= 32 chars)."""
        return [k.strip() for k in self.jwt_previous_secret_keys.split(",") if len(k.strip()) >= 32]

    def parsed_meeting_speaker_map(self) -> dict[str, str]:
        """Parse 'Display Name=user_id,other@acme.com=other' mapping for transcript ingest."""
        out: dict[str, str] = {}
        raw = self.meeting_speaker_map.strip()
        if not raw:
            return out
        for pair in raw.split(","):
            if "=" in pair:
                speaker, uid = pair.split("=", 1)
                if speaker.strip() and uid.strip():
                    out[speaker.strip().lower()] = uid.strip()
        return out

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
