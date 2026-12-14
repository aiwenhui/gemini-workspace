"""OAuth 2.0 + PKCE (S256) Authorization Server acting as a DingTalk OAuth 2.0 Broker.

Implements:
- GET /.well-known/oauth-protected-resource (RFC 9728)
- GET /.well-known/oauth-authorization-server (RFC 8414)
- GET /oauth/authorize -> redirects to DingTalk login (OAUTH_IDP_MODE=dingtalk) or local demo form (demo)
- GET /oauth/dingtalk/callback -> exchanges DingTalk authCode, loads user profile, issues MCP auth code
- POST /oauth/token -> authorization_code (PKCE S256) & refresh_token (with atomic rotation)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass, field
from threading import Lock
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from app.auth import create_signed_token, verify_signed_token
from app.config import Settings
from app.dingtalk import DingTalkAuthError, DingTalkOAuthClient

logger = logging.getLogger(__name__)
router = APIRouter(tags=["OAuth 2.0"])

_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_PKCE_S256_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9\-_]{43}$")


@dataclass
class _PendingAuthTransaction:
    upstream_state: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    scope: str
    client_state: str
    expires_at: float
    used: bool = False


@dataclass
class _AuthCodeRecord:
    code: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    scope: str
    subject: str
    expires_at: float
    claims: dict[str, Any] = field(default_factory=dict)
    used: bool = False


class OAuthStateStore:
    """Thread-safe in-memory store with TTL eviction for pending states, auth codes, and refresh JTIs.

    For multi-instance production deployments, back this store with Redis.
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._pending: dict[str, _PendingAuthTransaction] = {}
        self._codes: dict[str, _AuthCodeRecord] = {}
        self._revoked_refresh_jtis: dict[str, float] = {}

    def _purge_expired_locked(self, now: float) -> None:
        expired_pending = [
            k for k, v in self._pending.items() if v.used or now >= v.expires_at
        ]
        for k in expired_pending:
            del self._pending[k]

        expired_codes = [
            k for k, v in self._codes.items() if v.used or now >= v.expires_at
        ]
        for k in expired_codes:
            del self._codes[k]

        expired_jtis = [jti for jti, exp in self._revoked_refresh_jtis.items() if now >= exp]
        for jti in expired_jtis:
            del self._revoked_refresh_jtis[jti]

    def create_pending_auth(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        scope: str,
        client_state: str,
        ttl: int,
    ) -> str:
        now = time.time()
        upstream_state = secrets.token_urlsafe(24)
        txn = _PendingAuthTransaction(
            upstream_state=upstream_state,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            scope=scope,
            client_state=client_state,
            expires_at=now + ttl,
        )
        with self._lock:
            self._purge_expired_locked(now)
            self._pending[upstream_state] = txn
        return upstream_state

    def consume_pending_auth(self, upstream_state: str) -> _PendingAuthTransaction | None:
        now = time.time()
        with self._lock:
            txn = self._pending.pop(upstream_state, None)
            self._purge_expired_locked(now)
            if not txn or txn.used or now >= txn.expires_at:
                return None
            txn.used = True
            return txn

    def issue_code(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        scope: str,
        subject: str,
        ttl: int,
        claims: dict[str, Any] | None = None,
    ) -> str:
        now = time.time()
        code = secrets.token_urlsafe(32)
        record = _AuthCodeRecord(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            scope=scope,
            subject=subject,
            expires_at=now + ttl,
            claims=dict(claims or {}),
        )
        with self._lock:
            self._purge_expired_locked(now)
            self._codes[code] = record
        return code

    def consume_code(self, code: str) -> _AuthCodeRecord | None:
        now = time.time()
        with self._lock:
            record = self._codes.pop(code, None)
            self._purge_expired_locked(now)
            if not record or record.used or now >= record.expires_at:
                return None
            record.used = True
            return record

    def consume_refresh_jti(self, jti: str, exp: float) -> bool:
        """Atomically check and mark a refresh token JTI as revoked.

        Returns True if the JTI was unused and is now revoked; False if already revoked.
        """
        now = time.time()
        with self._lock:
            self._purge_expired_locked(now)
            if jti in self._revoked_refresh_jtis:
                return False
            self._revoked_refresh_jtis[jti] = exp
            return True


def _compute_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _append_query_params(url: str, params: dict[str, str]) -> str:
    parsed = urlparse(url)
    existing = parse_qs(parsed.query, keep_blank_values=True)
    merged: list[tuple[str, str]] = []
    for k, vals in existing.items():
        if k in params:
            continue
        for v in vals:
            merged.append((k, v))
    for k, v in params.items():
        merged.append((k, v))
    return urlunparse(parsed._replace(query=urlencode(merged)))


def _redirect_error(
    redirect_uri: str,
    *,
    error: str,
    description: str,
    client_state: str = "",
) -> RedirectResponse:
    params = {"error": error, "error_description": description}
    if client_state:
        params["state"] = client_state
    return RedirectResponse(url=_append_query_params(redirect_uri, params), status_code=302)


async def _parse_form_or_json(request: Request) -> dict[str, str]:
    raw_body = await request.body()
    try:
        decoded = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Request body must be valid UTF-8") from exc

    content_type = request.headers.get("content-type", "").lower()
    if "application/json" in content_type:
        try:
            data = json.loads(decoded or "{}")
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed JSON request body") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON request body must be an object")
        return {str(k): str(v) for k, v in data.items() if v is not None}

    parsed = parse_qs(decoded, keep_blank_values=True)
    return {k: vals[0] for k, vals in parsed.items() if vals}


def _resolve_and_validate_scopes(settings: Settings, raw_scope: str) -> str:
    requested = [s for s in raw_scope.split() if s]
    if not requested:
        return " ".join(settings.oauth_scopes)
    allowed = set(settings.oauth_scopes)
    invalid = [s for s in requested if s not in allowed]
    if invalid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported scope requested: {' '.join(invalid)}",
        )
    # Deduplicate while preserving order
    return " ".join(dict.fromkeys(requested))


def _validate_authorize_params(
    settings: Settings,
    *,
    response_type: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str,
) -> None:
    if response_type != "code":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only response_type=code is supported.",
        )
    if client_id not in settings.oauth_allowed_client_ids:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown client_id: {client_id!r}",
        )
    if redirect_uri not in settings.oauth_allowed_redirect_uris:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="redirect_uri does not exactly match any registered callback URI.",
        )
    if code_challenge_method != "S256" or not _PKCE_S256_CHALLENGE_RE.match(code_challenge):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="PKCE with code_challenge_method=S256 and a valid 43-char base64url code_challenge is required.",
        )


def _issue_token_pair(
    settings: Settings,
    *,
    subject: str,
    client_id: str,
    scope: str,
    extra_claims: dict[str, Any] | None = None,
) -> dict[str, Any]:
    now = int(time.time())
    identity_claims = {
        k: v
        for k, v in (extra_claims or {}).items()
        if k in ("idp", "name", "email", "union_id", "open_id", "corp_id") and v is not None
    }
    access_token = create_signed_token(
        {
            "iss": settings.base_url,
            "sub": subject,
            "client_id": client_id,
            "scope": scope,
            "token_type": "access_token",
            "iat": now,
            "exp": now + settings.oauth_access_token_ttl,
            "jti": secrets.token_hex(12),
            **identity_claims,
        },
        settings.oauth_signing_secret,
    )
    refresh_token = create_signed_token(
        {
            "iss": settings.base_url,
            "sub": subject,
            "client_id": client_id,
            "scope": scope,
            "token_type": "refresh_token",
            "iat": now,
            "exp": now + settings.oauth_refresh_token_ttl,
            "jti": secrets.token_hex(12),
            **identity_claims,
        },
        settings.oauth_signing_secret,
    )
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": settings.oauth_access_token_ttl,
        "refresh_token": refresh_token,
        "scope": scope,
    }


@router.get("/.well-known/oauth-protected-resource")
def oauth_protected_resource_metadata(request: Request) -> dict[str, Any]:
    """RFC 9728 Protected Resource Metadata for MCP OAuth discovery."""
    settings: Settings = request.app.state.settings
    return {
        "resource": f"{settings.base_url}/mcp",
        "authorization_servers": [settings.base_url],
        "scopes_supported": list(settings.oauth_scopes),
        "bearer_methods_supported": ["header"],
    }


@router.get("/.well-known/oauth-authorization-server")
def oauth_authorization_server_metadata(request: Request) -> dict[str, Any]:
    """RFC 8414 Authorization Server Metadata."""
    settings: Settings = request.app.state.settings
    return {
        "issuer": settings.base_url,
        "authorization_endpoint": f"{settings.base_url}/oauth/authorize",
        "token_endpoint": f"{settings.base_url}/oauth/token",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": list(settings.oauth_scopes),
    }


@router.get("/oauth/authorize")
def authorize_entry(
    request: Request,
    response_type: str = Query(...),
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    code_challenge: str = Query(...),
    code_challenge_method: str = Query("S256"),
    state: str = Query(""),
    scope: str = Query(""),
) -> Response:
    """Start OAuth 2.0 + PKCE flow: redirect to DingTalk (dingtalk) or render demo consent (demo)."""
    settings: Settings = request.app.state.settings
    store: OAuthStateStore = request.app.state.oauth_store
    _validate_authorize_params(
        settings,
        response_type=response_type,
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )
    resolved_scope = _resolve_and_validate_scopes(settings, scope)

    if settings.oauth_idp_mode == "dingtalk":
        dingtalk: DingTalkOAuthClient = request.app.state.dingtalk_client
        try:
            dingtalk.ensure_configured()
        except DingTalkAuthError as exc:
            logger.error("DingTalk authorize aborted: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="DingTalk OAuth is not properly configured on the server.",
            ) from exc

        upstream_state = store.create_pending_auth(
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            scope=resolved_scope,
            client_state=state,
            ttl=settings.oauth_auth_code_ttl,
        )
        dingtalk_login_url = dingtalk.build_authorize_url(state=upstream_state)
        return RedirectResponse(url=dingtalk_login_url, status_code=302)

    # Local offline demo consent page (OAUTH_IDP_MODE=demo)
    def _esc(val: str) -> str:
        return html.escape(val, quote=True)

    page = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <title>授权确认 - {_esc(settings.app_name)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; max-width: 480px; margin: 48px auto; padding: 24px; border: 1px solid #e5e7eb; border-radius: 12px; }}
    h1 {{ font-size: 20px; margin-top: 0; }}
    label {{ display: block; margin-top: 12px; font-size: 14px; color: #374151; }}
    input[type="text"] {{ width: 100%; padding: 8px 10px; margin-top: 4px; box-sizing: border-box; border: 1px solid #d1d5db; border-radius: 6px; }}
    .actions {{ display: flex; gap: 12px; margin-top: 20px; }}
    button {{ padding: 10px 18px; border-radius: 6px; border: none; cursor: pointer; font-size: 14px; }}
    .approve {{ background: #2563eb; color: #fff; }}
    .deny {{ background: #e5e7eb; color: #111827; }}
  </style>
</head>
<body>
  <h1>授权访问 {_esc(settings.app_name)}（本地演示模式）</h1>
  <p>客户端 <strong>{_esc(client_id)}</strong> 请求访问权限：<code>{_esc(resolved_scope)}</code></p>
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="response_type" value="{_esc(response_type)}" />
    <input type="hidden" name="client_id" value="{_esc(client_id)}" />
    <input type="hidden" name="redirect_uri" value="{_esc(redirect_uri)}" />
    <input type="hidden" name="code_challenge" value="{_esc(code_challenge)}" />
    <input type="hidden" name="code_challenge_method" value="{_esc(code_challenge_method)}" />
    <input type="hidden" name="state" value="{_esc(state)}" />
    <input type="hidden" name="scope" value="{_esc(resolved_scope)}" />
    <label>演示登录账号：
      <input type="text" name="subject" value="{_esc(settings.oauth_default_user)}" required />
    </label>
    <div class="actions">
      <button type="submit" name="decision" value="approve" class="approve">同意授权</button>
      <button type="submit" name="decision" value="deny" class="deny">拒绝</button>
    </div>
  </form>
</body>
</html>"""
    return HTMLResponse(content=page)


@router.get("/oauth/dingtalk/callback")
async def dingtalk_callback(
    request: Request,
    state: str = Query(...),
    authCode: str | None = Query(default=None),
    error: str | None = Query(default=None),
) -> RedirectResponse:
    """Handle DingTalk OAuth 2.0 callback, fetch user profile, and redirect back to QwenWork."""
    settings: Settings = request.app.state.settings
    store: OAuthStateStore = request.app.state.oauth_store
    dingtalk: DingTalkOAuthClient = request.app.state.dingtalk_client

    txn = store.consume_pending_auth(state)
    if not txn:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired OAuth state.",
        )

    if error or not authCode:
        return _redirect_error(
            txn.redirect_uri,
            error="access_denied",
            description="DingTalk authorization cancelled or missing authCode",
            client_state=txn.client_state,
        )

    try:
        token_data = await dingtalk.exchange_code(authCode)
        dt_user = await dingtalk.get_user_info(
            token_data["accessToken"],
            corp_id=token_data.get("corpId"),
        )
    except DingTalkAuthError as exc:
        logger.warning("DingTalk upstream OAuth callback failed: %s", exc)
        return _redirect_error(
            txn.redirect_uri,
            error="server_error",
            description="Upstream DingTalk authentication failed",
            client_state=txn.client_state,
        )

    mcp_code = store.issue_code(
        client_id=txn.client_id,
        redirect_uri=txn.redirect_uri,
        code_challenge=txn.code_challenge,
        scope=txn.scope,
        subject=f"dingtalk:{dt_user.union_id}",
        ttl=settings.oauth_auth_code_ttl,
        claims={
            "idp": "dingtalk",
            "name": dt_user.nick,
            "email": dt_user.email,
            "union_id": dt_user.union_id,
            "open_id": dt_user.open_id,
            "corp_id": dt_user.corp_id,
        },
    )
    params = {"code": mcp_code}
    if txn.client_state:
        params["state"] = txn.client_state
    return RedirectResponse(url=_append_query_params(txn.redirect_uri, params), status_code=302)


@router.post("/oauth/authorize")
async def authorize_submit(request: Request) -> RedirectResponse:
    """Handle local demo consent form submission (used only when OAUTH_IDP_MODE=demo)."""
    settings: Settings = request.app.state.settings
    if settings.oauth_idp_mode != "demo":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Direct form submission is disabled when OAUTH_IDP_MODE=dingtalk.",
        )

    store: OAuthStateStore = request.app.state.oauth_store
    try:
        form = await _parse_form_or_json(request)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    response_type = form.get("response_type", "")
    client_id = form.get("client_id", "")
    redirect_uri = form.get("redirect_uri", "")
    code_challenge = form.get("code_challenge", "")
    code_challenge_method = form.get("code_challenge_method", "S256")
    state = form.get("state", "")
    raw_scope = form.get("scope", "")
    subject = form.get("subject", "").strip() or settings.oauth_default_user
    decision = form.get("decision", "approve")

    _validate_authorize_params(
        settings,
        response_type=response_type,
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )
    resolved_scope = _resolve_and_validate_scopes(settings, raw_scope)

    if decision != "approve":
        return _redirect_error(
            redirect_uri,
            error="access_denied",
            description="User denied authorization",
            client_state=state,
        )

    code = store.issue_code(
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        scope=resolved_scope,
        subject=subject,
        ttl=settings.oauth_auth_code_ttl,
        claims={"idp": "demo", "name": subject},
    )
    params = {"code": code}
    if state:
        params["state"] = state
    return RedirectResponse(url=_append_query_params(redirect_uri, params), status_code=302)


def _oauth_error(error: str, description: str) -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={"error": error, "error_description": description},
        headers={"Cache-Control": "no-store"},
    )


@router.post("/oauth/token")
async def token_endpoint(request: Request) -> JSONResponse:
    """Exchange authorization_code (with PKCE S256) or refresh_token for Bearer tokens."""
    settings: Settings = request.app.state.settings
    store: OAuthStateStore = request.app.state.oauth_store
    try:
        form = await _parse_form_or_json(request)
    except ValueError as exc:
        return _oauth_error("invalid_request", str(exc))

    grant_type = form.get("grant_type", "")

    if grant_type == "authorization_code":
        code = form.get("code", "")
        client_id = form.get("client_id", "")
        redirect_uri = form.get("redirect_uri", "")
        code_verifier = form.get("code_verifier", "")

        record = store.consume_code(code)
        if not record:
            return _oauth_error("invalid_grant", "Invalid or expired code")
        if record.client_id != client_id or record.redirect_uri != redirect_uri:
            return _oauth_error("invalid_grant", "client_id or redirect_uri mismatch")
        if not code_verifier:
            return _oauth_error("invalid_request", "Missing code_verifier")
        if not _PKCE_VERIFIER_RE.match(code_verifier):
            return _oauth_error(
                "invalid_request",
                "code_verifier must be 43-128 chars from [A-Za-z0-9-._~]",
            )
        computed = _compute_s256_challenge(code_verifier)
        if not hmac.compare_digest(computed, record.code_challenge):
            return _oauth_error("invalid_grant", "PKCE verification failed")
        tokens = _issue_token_pair(
            settings,
            subject=record.subject,
            client_id=record.client_id,
            scope=record.scope,
            extra_claims=record.claims,
        )
        logger.info("Issued OAuth token pair for subject=%s client_id=%s", record.subject, record.client_id)
        return JSONResponse(content=tokens, headers={"Cache-Control": "no-store"})

    if grant_type == "refresh_token":
        refresh_token = form.get("refresh_token", "")
        if not refresh_token:
            return _oauth_error("invalid_request", "Missing refresh_token")
        try:
            claims = verify_signed_token(
                refresh_token,
                settings.oauth_signing_secret,
                expected_issuer=settings.base_url,
            )
        except Exception:
            return _oauth_error("invalid_grant", "Invalid or expired refresh_token")
        if claims.get("token_type") != "refresh_token":
            return _oauth_error("invalid_grant", "Not a refresh_token")

        token_client_id = str(claims.get("client_id", ""))
        if token_client_id not in settings.oauth_allowed_client_ids:
            return _oauth_error("invalid_grant", "Client is no longer allowed")
        req_client_id = form.get("client_id", "")
        if req_client_id and req_client_id != token_client_id:
            return _oauth_error("invalid_grant", "client_id mismatch")

        jti = str(claims.get("jti", ""))
        exp = float(claims["exp"])
        if not jti or not store.consume_refresh_jti(jti, exp):
            return _oauth_error("invalid_grant", "Refresh token revoked")

        tokens = _issue_token_pair(
            settings,
            subject=str(claims.get("sub", settings.oauth_default_user)),
            client_id=token_client_id,
            scope=str(claims.get("scope", " ".join(settings.oauth_scopes))),
            extra_claims=claims,
        )
        logger.info("Rotated refresh token for subject=%s client_id=%s", claims.get("sub"), token_client_id)
        return JSONResponse(content=tokens, headers={"Cache-Control": "no-store"})

    return _oauth_error("unsupported_grant_type", f"Unsupported grant_type: {grant_type!r}")
