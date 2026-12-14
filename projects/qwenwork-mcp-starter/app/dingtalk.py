"""DingTalk OAuth 2.0 upstream identity provider client.

Implements DingTalk's official OAuth 2.0 flow:
1. Redirect user to https://login.dingtalk.com/oauth2/auth
2. Exchange authCode at POST https://api.dingtalk.com/v1.0/oauth2/userAccessToken
3. Fetch user profile at GET https://api.dingtalk.com/v1.0/contact/users/me
   with header `x-acs-dingtalk-access-token`
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

from app.config import Settings

logger = logging.getLogger(__name__)


class DingTalkAuthError(Exception):
    """Raised when DingTalk OAuth token exchange or userinfo lookup fails."""


@dataclass(frozen=True)
class DingTalkUser:
    union_id: str
    open_id: str | None = None
    nick: str | None = None
    email: str | None = None
    mobile: str | None = None
    avatar_url: str | None = None
    corp_id: str | None = None


class DingTalkOAuthClient:
    """Async HTTP client for DingTalk OAuth 2.0 login and user profile lookup."""

    def __init__(
        self,
        settings: Settings,
        *,
        timeout: float = 10.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings
        self._timeout = timeout
        self._client = http_client
        self._owns_client = http_client is None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self._timeout)
        return self._client

    async def aclose(self) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    def ensure_configured(self) -> None:
        if not self._settings.dingtalk_client_id or not self._settings.dingtalk_client_secret:
            raise DingTalkAuthError(
                "DingTalk OAuth is enabled (OAUTH_IDP_MODE=dingtalk) but "
                "DINGTALK_CLIENT_ID or DINGTALK_CLIENT_SECRET is not configured."
            )

    def build_authorize_url(self, *, state: str) -> str:
        """Build the official DingTalk OAuth 2.0 login redirect URL."""
        self.ensure_configured()
        params: dict[str, str] = {
            "redirect_uri": self._settings.resolved_dingtalk_redirect_uri,
            "response_type": "code",
            "client_id": self._settings.dingtalk_client_id,
            "scope": self._settings.dingtalk_scope,
            "state": state,
            "prompt": self._settings.dingtalk_prompt,
        }
        if self._settings.dingtalk_corp_id:
            params["corpId"] = self._settings.dingtalk_corp_id
        return f"{self._settings.dingtalk_authorize_url}?{urlencode(params)}"

    async def _request_json(
        self,
        method: str,
        url: str,
        *,
        operation: str,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        client = self._get_client()
        try:
            resp = await client.request(method, url, json=json_body, headers=headers)
        except httpx.RequestError as exc:
            logger.warning("DingTalk %s request failed: %s", operation, exc)
            raise DingTalkAuthError(f"DingTalk {operation} network error") from exc

        if resp.status_code != 200:
            logger.warning(
                "DingTalk %s returned HTTP %s: %s",
                operation,
                resp.status_code,
                resp.text[:500],
            )
            raise DingTalkAuthError(f"DingTalk {operation} failed (HTTP {resp.status_code})")

        try:
            data = resp.json()
        except ValueError as exc:
            logger.warning("DingTalk %s returned invalid JSON", operation)
            raise DingTalkAuthError(f"DingTalk {operation} returned invalid JSON") from exc

        if not isinstance(data, dict):
            raise DingTalkAuthError(f"DingTalk {operation} returned unexpected payload type")
        return data

    async def exchange_code(self, auth_code: str) -> dict[str, Any]:
        """Exchange DingTalk authCode for userAccessToken."""
        self.ensure_configured()
        payload = {
            "clientId": self._settings.dingtalk_client_id,
            "clientSecret": self._settings.dingtalk_client_secret,
            "code": auth_code,
            "grantType": "authorization_code",
        }
        data = await self._request_json(
            "POST",
            self._settings.dingtalk_token_url,
            operation="userAccessToken",
            json_body=payload,
            headers={"Content-Type": "application/json"},
        )
        if not data.get("accessToken"):
            raise DingTalkAuthError("DingTalk token response missing accessToken")
        return data

    async def get_user_info(
        self,
        access_token: str,
        *,
        corp_id: str | None = None,
    ) -> DingTalkUser:
        """Retrieve authenticated DingTalk user profile using x-acs-dingtalk-access-token."""
        data = await self._request_json(
            "GET",
            self._settings.dingtalk_userinfo_url,
            operation="contact/users/me",
            headers={
                "x-acs-dingtalk-access-token": access_token,
                "Content-Type": "application/json",
            },
        )
        union_id = data.get("unionId") or data.get("openId")
        if not union_id:
            raise DingTalkAuthError("DingTalk userinfo missing unionId/openId")
        return DingTalkUser(
            union_id=str(union_id),
            open_id=data.get("openId"),
            nick=data.get("nick"),
            email=data.get("email"),
            mobile=data.get("mobile"),
            avatar_url=data.get("avatarUrl"),
            corp_id=corp_id or self._settings.dingtalk_corp_id or None,
        )
