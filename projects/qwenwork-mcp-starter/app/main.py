"""FastAPI application entrypoint mounting MCP, RESTful API, and OAuth 2.0 (DingTalk Broker) routes."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import Settings
from app.dingtalk import DingTalkOAuthClient
from app.mcp_server import router as mcp_router
from app.oauth_server import OAuthStateStore, router as oauth_router
from app.rest_api import router as rest_router
from app.service import OrderService


def _configure_logging() -> None:
    root_logger = logging.getLogger()
    if not root_logger.handlers:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        )


def create_app(
    settings: Settings | None = None,
    *,
    dingtalk_client: DingTalkOAuthClient | None = None,
) -> FastAPI:
    _configure_logging()
    active_settings = settings or Settings.from_env()
    active_settings.validate_startup()

    owns_dingtalk_client = dingtalk_client is None
    active_dingtalk = dingtalk_client or DingTalkOAuthClient(active_settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        try:
            yield
        finally:
            if owns_dingtalk_client:
                await active_dingtalk.aclose()

    app = FastAPI(
        title=active_settings.app_name,
        version=active_settings.app_version,
        description=(
            "QwenWork MCP Connector & RESTful API Starter. "
            "Supports auth_mode = none | api_key | oauth (PKCE S256 + DingTalk OAuth 2.0)."
        ),
        lifespan=lifespan,
    )

    app.state.settings = active_settings
    app.state.order_service = OrderService()
    app.state.oauth_store = OAuthStateStore()
    app.state.dingtalk_client = active_dingtalk

    cors_origins = list(active_settings.mcp_allowed_origins) or (
        ["*"] if active_settings.is_local_base_url else [active_settings.base_origin]
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[o for o in cors_origins if o],
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    @app.get("/health", tags=["Health"])
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "service": active_settings.server_key,
            "version": active_settings.app_version,
            "auth_mode": active_settings.auth_mode,
        }

    app.include_router(oauth_router)
    app.include_router(mcp_router)
    app.include_router(rest_router)
    return app


app = create_app()
