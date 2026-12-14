"""Unified authentication supporting none, api_key, and OAuth 2.0 Bearer tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import math
import time
from dataclasses import dataclass
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request, status

from app.config import AuthMode, Settings

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AuthPrincipal:
    mode: AuthMode
    subject: str
    scopes: tuple[str, ...] = ()
    client_id: str | None = None
    idp: str | None = None
    name: str | None = None
    email: str | None = None
    union_id: str | None = None
    open_id: str | None = None
    corp_id: str | None = None

    @property
    def owner_scope(self) -> str | None:
        """Return subject for per-user tenant isolation in OAuth mode, else None."""
        return self.subject if self.mode == "oauth" else None


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def create_signed_token(payload: dict[str, Any], secret: str) -> str:
    """Create a compact HS256 JWT without third-party dependencies."""
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


def verify_signed_token(
    token: str,
    secret: str,
    *,
    expected_issuer: str | None = None,
) -> dict[str, Any]:
    """Verify an HS256 JWT header, signature, issuer, and expiration."""
    parts = token.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        raise ValueError("Malformed token")
    header_b64, payload_b64, sig_b64 = parts

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    actual_sig = _b64url_decode(sig_b64)
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise ValueError("Invalid token signature")

    header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
    if not isinstance(header, dict) or header.get("alg") != "HS256" or header.get("typ") != "JWT":
        raise ValueError("Unsupported token header")

    payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Malformed token payload")

    if expected_issuer is not None and payload.get("iss") != expected_issuer:
        raise ValueError("Invalid token issuer")

    exp = payload.get("exp")
    if (
        isinstance(exp, bool)
        or not isinstance(exp, (int, float))
        or math.isnan(exp)
        or time.time() >= exp
    ):
        raise ValueError("Token expired")
    return payload


def _build_www_authenticate(settings: Settings, *, error: str | None = None, scope: str | None = None) -> str:
    resource_metadata_url = f"{settings.base_url}/.well-known/oauth-protected-resource"
    parts = [f'Bearer resource_metadata="{resource_metadata_url}"']
    if error:
        parts.append(f'error="{error}"')
    if scope:
        parts.append(f'scope="{scope}"')
    return ", ".join(parts)


def authenticate_request(request: Request, settings: Settings) -> AuthPrincipal:
    """Validate incoming HTTP request according to configured AUTH_MODE."""
    if settings.auth_mode == "none":
        return AuthPrincipal(mode="none", subject="anonymous", scopes=settings.oauth_scopes)

    if settings.auth_mode == "api_key":
        raw_header = request.headers.get(settings.api_key_header)
        if not raw_header:
            logger.warning("API key auth failed: missing header %s", settings.api_key_header)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Missing required API key header: {settings.api_key_header}",
            )
        candidate = raw_header
        if settings.api_key_prefix:
            if not candidate.startswith(settings.api_key_prefix):
                logger.warning("API key auth failed: invalid prefix")
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=f"API key header must start with prefix {settings.api_key_prefix!r}",
                )
            candidate = candidate[len(settings.api_key_prefix) :]
        stripped_candidate = candidate.strip()
        matched = bool(stripped_candidate) and any(
            bool(valid_key) and hmac.compare_digest(stripped_candidate, valid_key)
            for valid_key in settings.api_keys
        )
        if not matched:
            logger.warning("API key auth failed: invalid key")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key",
            )
        return AuthPrincipal(mode="api_key", subject="api-key-user", scopes=settings.oauth_scopes)

    # OAuth 2.0 Bearer Token mode
    www_authenticate = _build_www_authenticate(settings)
    auth_header = request.headers.get("Authorization", "")
    scheme, _, raw_token = auth_header.partition(" ")
    token = raw_token.strip()
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization Bearer token",
            headers={"WWW-Authenticate": www_authenticate},
        )

    try:
        claims = verify_signed_token(
            token,
            settings.oauth_signing_secret,
            expected_issuer=settings.base_url,
        )
    except Exception as exc:
        logger.warning("Bearer token validation failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired Bearer token",
            headers={"WWW-Authenticate": _build_www_authenticate(settings, error="invalid_token")},
        ) from exc

    if claims.get("token_type") != "access_token":
        logger.warning("Bearer token rejected: unexpected token_type=%r", claims.get("token_type"))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type",
            headers={"WWW-Authenticate": _build_www_authenticate(settings, error="invalid_token")},
        )

    scopes = tuple(s for s in str(claims.get("scope", "")).split() if s)
    return AuthPrincipal(
        mode="oauth",
        subject=str(claims.get("sub", "oauth-user")),
        scopes=scopes,
        client_id=claims.get("client_id"),
        idp=claims.get("idp"),
        name=claims.get("name"),
        email=claims.get("email"),
        union_id=claims.get("union_id"),
        open_id=claims.get("open_id"),
        corp_id=claims.get("corp_id"),
    )


def ensure_scopes(
    principal: AuthPrincipal,
    settings: Settings,
    *required_scopes: str,
) -> None:
    """Enforce OAuth scopes when AUTH_MODE=oauth (RFC 6750 insufficient_scope)."""
    if principal.mode != "oauth" or not required_scopes:
        return
    missing = [scope for scope in required_scopes if scope not in principal.scopes]
    if missing:
        scope_str = " ".join(required_scopes)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Insufficient scope; required: {scope_str}",
            headers={
                "WWW-Authenticate": _build_www_authenticate(
                    settings,
                    error="insufficient_scope",
                    scope=scope_str,
                )
            },
        )


def require_auth(request: Request) -> AuthPrincipal:
    """FastAPI dependency enforcing the active authentication mode."""
    settings: Settings = request.app.state.settings
    return authenticate_request(request, settings)


def require_scopes(*required_scopes: str) -> Callable[..., AuthPrincipal]:
    """FastAPI dependency factory enforcing both authentication and required scopes."""

    def _dependency(
        request: Request,
        principal: AuthPrincipal = Depends(require_auth),
    ) -> AuthPrincipal:
        settings: Settings = request.app.state.settings
        ensure_scopes(principal, settings, *required_scopes)
        return principal

    return _dependency
