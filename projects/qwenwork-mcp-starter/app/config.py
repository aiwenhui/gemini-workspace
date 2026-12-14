"""Application configuration loaded from environment variables (.env)."""

from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlparse

from dotenv import load_dotenv

logger = logging.getLogger(__name__)

AuthMode = Literal["none", "api_key", "oauth"]
OAuthIdpMode = Literal["dingtalk", "demo"]

DEFAULT_QWENWORK_REDIRECT_URIS = (
    "qwenwork-cn://mcp-oauth",
    "https://nango.qwenwork.cn/oauth/callback",
)
# Marker prefix identifying generated dev-default credentials. validate_startup()
# refuses any value carrying this prefix on non-local base URLs (fail-closed).
INSECURE_DEFAULT_PREFIX = "insecure-dev-default"


def insecure_dev_default() -> str:
    """Random per-process placeholder so localhost quickstart needs no config.

    Placeholder credentials are never hardcoded in source; production must set
    real credentials because validate_startup() rejects marker values off localhost.
    """
    return f"{INSECURE_DEFAULT_PREFIX}-{secrets.token_urlsafe(24)}"


def _split_csv_env(env_name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    """Read a comma-separated env var; fail-closed if explicitly set to empty."""
    raw = os.getenv(env_name)
    if raw is None:
        return default
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _split_optional_csv_env(env_name: str) -> tuple[str, ...]:
    raw = os.getenv(env_name)
    if not raw:
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _parse_positive_int(env_name: str, default: int) -> int:
    raw = os.getenv(env_name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{env_name} must be a positive integer (got {raw!r}).") from exc
    if value <= 0:
        raise ValueError(f"{env_name} must be > 0 (got {value}).")
    return value


@dataclass(frozen=True)
class Settings:
    """Runtime settings for the MCP + RESTful API service."""

    app_name: str = "QwenWork MCP Starter"
    app_version: str = "1.0.0"
    server_key: str = "qwenwork-mcp-starter"
    base_url: str = "http://localhost:8000"
    auth_mode: AuthMode = "none"

    # Optional explicit Origin allowlist for browser-based /mcp calls (CORS / DNS rebinding defense)
    mcp_allowed_origins: tuple[str, ...] = ()

    # API Key authentication settings
    api_key_header: str = "X-API-Key"
    api_key_prefix: str = ""
    api_keys: tuple[str, ...] = field(
        default_factory=lambda: (insecure_dev_default(),)
    )

    # OAuth 2.0 + PKCE (S256) settings
    oauth_idp_mode: OAuthIdpMode = "dingtalk"
    oauth_signing_secret: str = field(default_factory=insecure_dev_default)
    oauth_allowed_client_ids: tuple[str, ...] = ("qwenwork",)
    oauth_allowed_redirect_uris: tuple[str, ...] = DEFAULT_QWENWORK_REDIRECT_URIS
    oauth_access_token_ttl: int = 3600
    oauth_refresh_token_ttl: int = 86400 * 7
    oauth_auth_code_ttl: int = 300
    oauth_default_user: str = "demo-user@example.com"
    oauth_scopes: tuple[str, ...] = field(
        default_factory=lambda: ("orders:read", "orders:write")
    )

    # DingTalk OAuth 2.0 upstream identity provider settings (used when oauth_idp_mode="dingtalk")
    dingtalk_client_id: str = ""
    dingtalk_client_secret: str = ""
    dingtalk_redirect_uri: str = ""
    dingtalk_scope: str = "openid"
    dingtalk_prompt: str = "consent"
    dingtalk_corp_id: str = ""
    dingtalk_authorize_url: str = "https://login.dingtalk.com/oauth2/auth"
    dingtalk_token_url: str = "https://api.dingtalk.com/v1.0/oauth2/userAccessToken"
    dingtalk_userinfo_url: str = "https://api.dingtalk.com/v1.0/contact/users/me"

    @property
    def is_local_base_url(self) -> bool:
        hostname = (urlparse(self.base_url).hostname or "").lower()
        return hostname in {"localhost", "127.0.0.1", "::1"}

    @property
    def base_origin(self) -> str:
        parsed = urlparse(self.base_url)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}".lower()
        return ""

    @property
    def resolved_dingtalk_redirect_uri(self) -> str:
        return self.dingtalk_redirect_uri or f"{self.base_url}/oauth/dingtalk/callback"

    def validate_startup(self) -> None:
        """Fail-closed on broken configuration and block insecure defaults on non-local URLs."""
        if self.auth_mode == "api_key":
            if not self.api_keys or any(not k for k in self.api_keys):
                raise ValueError("AUTH_MODE=api_key requires at least one non-empty API key.")
            default_keys = [
                k for k in self.api_keys if k.startswith(INSECURE_DEFAULT_PREFIX)
            ]
            if default_keys:
                msg = f"Generated dev-default API key {default_keys[0]!r} is active."
                if not self.is_local_base_url:
                    raise ValueError(f"{msg} Replace API_KEYS before deploying to {self.base_url}.")
                logger.warning("%s Replace API_KEYS before deploying publicly.", msg)

        if self.auth_mode == "oauth":
            if not self.oauth_allowed_client_ids:
                raise ValueError("AUTH_MODE=oauth requires non-empty OAUTH_ALLOWED_CLIENT_IDS.")
            if not self.oauth_allowed_redirect_uris:
                raise ValueError("AUTH_MODE=oauth requires non-empty OAUTH_ALLOWED_REDIRECT_URIS.")
            if (
                self.oauth_access_token_ttl <= 0
                or self.oauth_refresh_token_ttl <= 0
                or self.oauth_auth_code_ttl <= 0
            ):
                raise ValueError("OAuth token/code TTL values must be positive integers.")

            weak_secret = (
                self.oauth_signing_secret.startswith(INSECURE_DEFAULT_PREFIX)
                or len(self.oauth_signing_secret) < 32
            )
            if weak_secret:
                msg = (
                    "OAUTH_SIGNING_SECRET uses the default value or is shorter than 32 characters."
                )
                if not self.is_local_base_url:
                    raise ValueError(
                        f"{msg} Set a high-entropy secret (>=32 chars) for {self.base_url}."
                    )
                logger.warning("%s Set a >=32-char secret before public deployment.", msg)

            if self.oauth_idp_mode == "dingtalk" and (
                not self.dingtalk_client_id or not self.dingtalk_client_secret
            ):
                msg = (
                    "OAUTH_IDP_MODE=dingtalk is active without DINGTALK_CLIENT_ID / "
                    "DINGTALK_CLIENT_SECRET."
                )
                if not self.is_local_base_url:
                    raise ValueError(msg)
                logger.warning("%s /oauth/authorize will fail until DingTalk credentials are set.", msg)

            if self.oauth_idp_mode == "demo":
                logger.warning(
                    "OAUTH_IDP_MODE=demo is enabled; anyone can self-assert identity on /oauth/authorize."
                )

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        raw_mode = os.getenv("AUTH_MODE", "none").strip().lower()
        if raw_mode not in ("none", "api_key", "oauth"):
            raise ValueError(
                f"Unsupported AUTH_MODE={raw_mode!r}. Expected 'none', 'api_key', or 'oauth'."
            )
        raw_idp = os.getenv("OAUTH_IDP_MODE", "dingtalk").strip().lower()
        if raw_idp not in ("dingtalk", "demo"):
            raise ValueError(
                f"Unsupported OAUTH_IDP_MODE={raw_idp!r}. Expected 'dingtalk' or 'demo'."
            )
        return cls(
            app_name=os.getenv("APP_NAME", "QwenWork MCP Starter"),
            app_version=os.getenv("APP_VERSION", "1.0.0"),
            server_key=os.getenv("SERVER_KEY", "qwenwork-mcp-starter"),
            base_url=os.getenv("BASE_URL", "http://localhost:8000").rstrip("/"),
            auth_mode=raw_mode,  # type: ignore[arg-type]
            mcp_allowed_origins=_split_optional_csv_env("MCP_ALLOWED_ORIGINS"),
            api_key_header=os.getenv("API_KEY_HEADER", "X-API-Key"),
            api_key_prefix=os.getenv("API_KEY_PREFIX", ""),
            api_keys=_split_csv_env("API_KEYS", (insecure_dev_default(),)),
            oauth_idp_mode=raw_idp,  # type: ignore[arg-type]
            oauth_signing_secret=os.getenv("OAUTH_SIGNING_SECRET", insecure_dev_default()),
            oauth_allowed_client_ids=_split_csv_env(
                "OAUTH_ALLOWED_CLIENT_IDS", ("qwenwork",)
            ),
            oauth_allowed_redirect_uris=_split_csv_env(
                "OAUTH_ALLOWED_REDIRECT_URIS", DEFAULT_QWENWORK_REDIRECT_URIS
            ),
            oauth_access_token_ttl=_parse_positive_int("OAUTH_ACCESS_TOKEN_TTL", 3600),
            oauth_refresh_token_ttl=_parse_positive_int("OAUTH_REFRESH_TOKEN_TTL", 604800),
            oauth_auth_code_ttl=_parse_positive_int("OAUTH_AUTH_CODE_TTL", 300),
            oauth_default_user=os.getenv("OAUTH_DEFAULT_USER", "demo-user@example.com"),
            oauth_scopes=_split_csv_env("OAUTH_SCOPES", ("orders:read", "orders:write")),
            dingtalk_client_id=os.getenv("DINGTALK_CLIENT_ID", "").strip(),
            dingtalk_client_secret=os.getenv("DINGTALK_CLIENT_SECRET", "").strip(),
            dingtalk_redirect_uri=os.getenv("DINGTALK_REDIRECT_URI", "").strip(),
            dingtalk_scope=os.getenv("DINGTALK_SCOPE", "openid").strip() or "openid",
            dingtalk_prompt=os.getenv("DINGTALK_PROMPT", "consent").strip() or "consent",
            dingtalk_corp_id=os.getenv("DINGTALK_CORP_ID", "").strip(),
            dingtalk_authorize_url=os.getenv(
                "DINGTALK_AUTHORIZE_URL", "https://login.dingtalk.com/oauth2/auth"
            ).strip(),
            dingtalk_token_url=os.getenv(
                "DINGTALK_TOKEN_URL", "https://api.dingtalk.com/v1.0/oauth2/userAccessToken"
            ).strip(),
            dingtalk_userinfo_url=os.getenv(
                "DINGTALK_USERINFO_URL", "https://api.dingtalk.com/v1.0/contact/users/me"
            ).strip(),
        )
