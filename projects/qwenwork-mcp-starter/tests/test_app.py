"""End-to-end and adversarial tests covering auth, OAuth PKCE, MCP, REST, config, and packaging."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import tempfile
import time
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

import httpx
from fastapi.testclient import TestClient

from app.auth import create_signed_token
from app.config import Settings
from app.dingtalk import DingTalkAuthError, DingTalkOAuthClient, DingTalkUser
from app.main import create_app
from app.models import OrderCreateRequest
from scripts.package_connector import build_connector_zip, validate_configs


def _pkce_pair(verifier: str) -> tuple[str, str]:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


class FakeDingTalkOAuthClient(DingTalkOAuthClient):
    """Test double simulating DingTalk OAuth token exchange and userinfo API."""

    def __init__(self, settings: Settings, *, union_id: str = "dt-union-8888") -> None:
        super().__init__(settings)
        self.received_auth_codes: list[str] = []
        self.union_id = union_id
        self.fail_network = False

    async def exchange_code(self, auth_code: str) -> dict[str, Any]:
        if self.fail_network:
            raise DingTalkAuthError("DingTalk userAccessToken network error")
        self.received_auth_codes.append(auth_code)
        return {
            "accessToken": f"dt-access-{auth_code}",
            "refreshToken": f"dt-refresh-{auth_code}",
            "expireIn": 7200,
            "corpId": "ding-corp-001",
        }

    async def get_user_info(
        self,
        access_token: str,
        *,
        corp_id: str | None = None,
    ) -> DingTalkUser:
        return DingTalkUser(
            union_id=self.union_id,
            open_id=f"open-{self.union_id}",
            nick="林小钉",
            email="lin.ding@example.com",
            mobile="13800000000",
            corp_id=corp_id or "ding-corp-001",
        )


class TestNoneAuthMode(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(create_app(Settings(auth_mode="none")))

    def test_health_and_rest_crud(self) -> None:
        r = self.client.get("/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["auth_mode"], "none")
        self.assertNotIn("oauth_idp_mode", r.json())

        list_resp = self.client.get("/api/v1/orders")
        self.assertEqual(list_resp.status_code, 200)
        self.assertGreaterEqual(list_resp.json()["total"], 3)

        payload = {
            "customer_name": "赵六",
            "item_summary": "测试服务包",
            "amount": 199.5,
            "idempotency_key": "rest-idem-001",
        }
        c1 = self.client.post("/api/v1/orders", json=payload)
        c2 = self.client.post("/api/v1/orders", json=payload)
        self.assertEqual(c1.status_code, 201)
        self.assertEqual(c1.json()["order_id"], c2.json()["order_id"])

        order_id = c1.json()["order_id"]
        bad_cancel = self.client.post(
            f"/api/v1/orders/{order_id}/cancel",
            json={"reason": "不需要了", "confirm": False},
        )
        self.assertEqual(bad_cancel.status_code, 400)

        ok_cancel = self.client.post(
            f"/api/v1/orders/{order_id}/cancel",
            json={"reason": "不需要了", "confirm": True},
        )
        self.assertEqual(ok_cancel.status_code, 200)
        self.assertEqual(ok_cancel.json()["status"], "cancelled")
        self.assertEqual(ok_cancel.json()["cancel_reason"], "不需要了")
        self.assertEqual(ok_cancel.json()["item_summary"], "测试服务包")

    def test_validation_rejects_blank_strings_and_inf(self) -> None:
        blank_resp = self.client.post(
            "/api/v1/orders",
            json={"customer_name": "   ", "item_summary": "x", "amount": 10},
        )
        self.assertEqual(blank_resp.status_code, 422)

        bad_currency = self.client.post(
            "/api/v1/orders",
            json={"customer_name": "张三", "item_summary": "x", "amount": 10, "currency": "123"},
        )
        self.assertEqual(bad_currency.status_code, 422)

        with self.assertRaises(Exception):
            OrderCreateRequest(customer_name="张三", item_summary="x", amount=float("inf"))

    def test_mcp_protocol_and_tools(self) -> None:
        init_resp = self.client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        self.assertEqual(init_resp.status_code, 200)
        self.assertIn("protocolVersion", init_resp.json()["result"])

        notif_resp = self.client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        self.assertEqual(notif_resp.status_code, 202)

        other_notif = self.client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}},
        )
        self.assertEqual(other_notif.status_code, 202)

        tools_resp = self.client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        tool_names = [t["name"] for t in tools_resp.json()["result"]["tools"]]
        self.assertEqual(tool_names, ["get_order", "list_orders", "create_order", "cancel_order"])

        get_ok = self.client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "get_order", "arguments": {"order_id": "ORD-2026-0001"}},
            },
        )
        res_ok = get_ok.json()["result"]
        self.assertFalse(res_ok["isError"])
        self.assertTrue(res_ok["structuredContent"]["found"])

        get_missing = self.client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "get_order", "arguments": {"order_id": "ORD-NOT-EXIST"}},
            },
        )
        res_missing = get_missing.json()["result"]
        self.assertFalse(res_missing["isError"])
        self.assertFalse(res_missing["structuredContent"]["found"])

        create_mcp = self.client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "create_order",
                    "arguments": {
                        "customer_name": "孙七",
                        "item_summary": "MCP 创建的订单",
                        "amount": 520,
                        "idempotency_key": "mcp-idem-001",
                    },
                },
            },
        )
        order_id = create_mcp.json()["result"]["structuredContent"]["order"]["order_id"]
        rest_get = self.client.get(f"/api/v1/orders/{order_id}")
        self.assertEqual(rest_get.status_code, 200)
        self.assertEqual(rest_get.json()["customer_name"], "孙七")

        # String "false" MUST NOT evaluate to True and cancel the order
        str_false_cancel = self.client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "cancel_order",
                    "arguments": {"order_id": order_id, "reason": "误操作", "confirm": "false"},
                },
            },
        )
        self.assertEqual(str_false_cancel.status_code, 200)
        self.assertTrue(str_false_cancel.json()["result"]["isError"])
        self.assertEqual(self.client.get(f"/api/v1/orders/{order_id}").json()["status"], "pending")

        # Invalid list_orders arguments must return isError=True, not HTTP 500
        bad_list = self.client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "list_orders", "arguments": {"limit": "abc", "customer_name": 123}},
            },
        )
        self.assertEqual(bad_list.status_code, 200)
        self.assertTrue(bad_list.json()["result"]["isError"])

    def test_mcp_batch_origin_and_errors(self) -> None:
        # Invalid JSON -> -32700
        bad_json = self.client.post("/mcp", content="{bad", headers={"Content-Type": "application/json"})
        self.assertEqual(bad_json.status_code, 400)
        self.assertEqual(bad_json.json()["error"]["code"], -32700)

        # Invalid arguments type [] -> -32602
        bad_args = self.client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "get_order", "arguments": []},
            },
        )
        self.assertEqual(bad_args.json()["error"]["code"], -32602)

        # Unknown method -> -32601
        unknown_method = self.client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "resources/list"},
        )
        self.assertEqual(unknown_method.json()["error"]["code"], -32601)

        # Batch JSON-RPC request
        batch = self.client.post(
            "/mcp",
            json=[
                {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "initialize"},
            ],
        )
        self.assertEqual(batch.status_code, 200)
        self.assertEqual(len(batch.json()), 2)
        self.assertEqual(batch.json()[0]["result"], {})
        self.assertEqual(batch.json()[1]["error"]["code"], -32600)

        # Disallowed Origin -> 403
        evil_origin = self.client.post(
            "/mcp",
            headers={"Origin": "https://evil.attacker.com"},
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        self.assertEqual(evil_origin.status_code, 403)

        self.assertEqual(self.client.get("/mcp").status_code, 405)
        self.assertEqual(self.client.delete("/mcp").status_code, 204)


class TestApiKeyAuthMode(unittest.TestCase):
    def setUp(self) -> None:
        settings = Settings(
            auth_mode="api_key",
            api_key_header="X-API-Key",
            api_keys=("secret-key-123", "secret-key-456"),
        )
        self.client = TestClient(create_app(settings))

    def test_api_key_enforced_on_mcp_and_rest(self) -> None:
        self.assertEqual(self.client.get("/api/v1/orders").status_code, 401)
        self.assertEqual(
            self.client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code,
            401,
        )
        self.assertEqual(
            self.client.get("/api/v1/orders", headers={"X-API-Key": "wrong"}).status_code,
            401,
        )

        for key in ("secret-key-123", "secret-key-456"):
            headers = {"X-API-Key": key}
            self.assertEqual(self.client.get("/api/v1/orders", headers=headers).status_code, 200)
            mcp_ok = self.client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            self.assertEqual(mcp_ok.status_code, 200)

    def test_api_key_prefix_bearer_mode(self) -> None:
        bearer_settings = Settings(
            auth_mode="api_key",
            api_key_header="Authorization",
            api_key_prefix="Bearer ",
            api_keys=("prefixed-key-abc",),
        )
        client = TestClient(create_app(bearer_settings))
        self.assertEqual(
            client.get("/api/v1/orders", headers={"Authorization": "prefixed-key-abc"}).status_code,
            401,
        )
        self.assertEqual(
            client.get(
                "/api/v1/orders", headers={"Authorization": "Bearer prefixed-key-abc"}
            ).status_code,
            200,
        )


class TestDingTalkOAuthBrokerMode(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings(
            auth_mode="oauth",
            oauth_idp_mode="dingtalk",
            base_url="https://api.example.com",
            oauth_signing_secret=secrets.token_urlsafe(32),
            dingtalk_client_id="ding-app-key-demo",
            dingtalk_client_secret=secrets.token_urlsafe(24),
            dingtalk_scope="openid",
        )
        self.fake_dt = FakeDingTalkOAuthClient(self.settings)
        self.client = TestClient(create_app(self.settings, dingtalk_client=self.fake_dt))

    def _complete_oauth_login(self, verifier: str, scope: str = "") -> dict[str, Any]:
        _, challenge = _pkce_pair(verifier)
        qwen_redirect = "qwenwork-cn://mcp-oauth"
        params = {
            "response_type": "code",
            "client_id": "qwenwork",
            "redirect_uri": qwen_redirect,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "qwen-state-xyz",
        }
        if scope:
            params["scope"] = scope
        auth_resp = self.client.get("/oauth/authorize", params=params, follow_redirects=False)
        self.assertEqual(auth_resp.status_code, 302)
        upstream_state = parse_qs(urlparse(auth_resp.headers["location"]).query)["state"][0]
        cb_resp = self.client.get(
            "/oauth/dingtalk/callback",
            params={"authCode": "dt-code-login", "state": upstream_state},
            follow_redirects=False,
        )
        self.assertEqual(cb_resp.status_code, 302)
        mcp_code = parse_qs(urlparse(cb_resp.headers["location"]).query)["code"][0]
        token_resp = self.client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": mcp_code,
                "client_id": "qwenwork",
                "redirect_uri": qwen_redirect,
                "code_verifier": verifier,
            },
        )
        self.assertEqual(token_resp.status_code, 200)
        return token_resp.json()

    def test_full_dingtalk_broker_pkce_s256_and_refresh_flow(self) -> None:
        unauth = self.client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        self.assertEqual(unauth.status_code, 401)
        self.assertIn("resource_metadata=", unauth.headers.get("www-authenticate", ""))

        prm = self.client.get("/.well-known/oauth-protected-resource")
        self.assertEqual(prm.status_code, 200)
        self.assertEqual(prm.json()["resource"], "https://api.example.com/mcp")

        asm = self.client.get("/.well-known/oauth-authorization-server")
        self.assertEqual(asm.status_code, 200)
        self.assertIn("S256", asm.json()["code_challenge_methods_supported"])

        verifier, challenge = _pkce_pair("super-secret-pkce-verifier-string-1234567890")
        qwen_redirect = "qwenwork-cn://mcp-oauth"
        qwen_state = "qwen-state-xyz"

        auth_resp = self.client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "qwenwork",
                "redirect_uri": qwen_redirect,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": qwen_state,
            },
            follow_redirects=False,
        )
        self.assertEqual(auth_resp.status_code, 302)
        dt_redirect = urlparse(auth_resp.headers["location"])
        self.assertEqual(dt_redirect.netloc, "login.dingtalk.com")
        dt_qs = parse_qs(dt_redirect.query)
        upstream_state = dt_qs["state"][0]

        cb_resp = self.client.get(
            "/oauth/dingtalk/callback",
            params={"authCode": "dt-code-abc123", "state": upstream_state},
            follow_redirects=False,
        )
        self.assertEqual(cb_resp.status_code, 302)
        self.assertEqual(self.fake_dt.received_auth_codes, ["dt-code-abc123"])
        qwen_cb = urlparse(cb_resp.headers["location"])
        qwen_qs = parse_qs(qwen_cb.query)
        self.assertEqual(qwen_qs["state"][0], qwen_state)
        mcp_code = qwen_qs["code"][0]

        # Replaying upstream_state must fail
        replay_cb = self.client.get(
            "/oauth/dingtalk/callback",
            params={"authCode": "dt-code-abc123", "state": upstream_state},
            follow_redirects=False,
        )
        self.assertEqual(replay_cb.status_code, 400)

        token_resp = self.client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": mcp_code,
                "client_id": "qwenwork",
                "redirect_uri": qwen_redirect,
                "code_verifier": verifier,
            },
        )
        self.assertEqual(token_resp.status_code, 200)
        tokens = token_resp.json()
        access_token = tokens["access_token"]
        refresh_token = tokens["refresh_token"]

        headers = {"Authorization": f"Bearer {access_token}"}
        me = self.client.get("/api/v1/me", headers=headers)
        self.assertEqual(me.status_code, 200)
        me_data = me.json()
        self.assertEqual(me_data["idp"], "dingtalk")
        self.assertEqual(me_data["subject"], "dingtalk:dt-union-8888")
        self.assertEqual(me_data["union_id"], "dt-union-8888")

        mcp_list = self.client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 10, "method": "tools/list"},
        )
        self.assertEqual(mcp_list.status_code, 200)
        self.assertEqual(len(mcp_list.json()["result"]["tools"]), 4)

        # Concurrent refresh race test: only 1 request may succeed
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(
                pool.map(
                    lambda _: self.client.post(
                        "/oauth/token",
                        data={
                            "grant_type": "refresh_token",
                            "refresh_token": refresh_token,
                            "client_id": "qwenwork",
                        },
                    ),
                    range(4),
                )
            )
        success_resps = [r for r in results if r.status_code == 200]
        fail_resps = [r for r in results if r.status_code == 400]
        self.assertEqual(len(success_resps), 1)
        self.assertEqual(len(fail_resps), 3)

        new_access = success_resps[0].json()["access_token"]
        me_after_refresh = self.client.get(
            "/api/v1/me", headers={"Authorization": f"Bearer {new_access}"}
        )
        self.assertEqual(me_after_refresh.status_code, 200)
        self.assertEqual(me_after_refresh.json()["union_id"], "dt-union-8888")

    def test_oauth_tenant_isolation_and_scope_enforcement(self) -> None:
        user_a_tokens = self._complete_oauth_login("user-a-pkce-verifier-string-1234567890123456")
        user_a_headers = {"Authorization": f"Bearer {user_a_tokens['access_token']}"}

        # User A creates an order with idempotency_key="shared-idem"
        create_a = self.client.post(
            "/api/v1/orders",
            headers=user_a_headers,
            json={
                "customer_name": "用户A客户",
                "item_summary": "A的订单",
                "amount": 100,
                "idempotency_key": "shared-idem",
            },
        )
        self.assertEqual(create_a.status_code, 201)
        order_a_id = create_a.json()["order_id"]

        # Switch simulated DingTalk user to User B
        self.fake_dt.union_id = "dt-union-other"
        user_b_read_only = self._complete_oauth_login(
            "user-b-pkce-verifier-string-1234567890123456",
            scope="orders:read",
        )
        user_b_ro_headers = {"Authorization": f"Bearer {user_b_read_only['access_token']}"}

        # User B cannot read User A's order or seed orders
        self.assertEqual(
            self.client.get(f"/api/v1/orders/{order_a_id}", headers=user_b_ro_headers).status_code,
            404,
        )
        self.assertEqual(
            self.client.get("/api/v1/orders", headers=user_b_ro_headers).json()["total"],
            0,
        )

        # User B with orders:read only gets 403 insufficient_scope on write endpoints
        write_denied_rest = self.client.post(
            "/api/v1/orders",
            headers=user_b_ro_headers,
            json={"customer_name": "B", "item_summary": "x", "amount": 50},
        )
        self.assertEqual(write_denied_rest.status_code, 403)
        self.assertIn("insufficient_scope", write_denied_rest.headers.get("www-authenticate", ""))

        write_denied_mcp = self.client.post(
            "/mcp",
            headers=user_b_ro_headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "create_order",
                    "arguments": {"customer_name": "B", "item_summary": "x", "amount": 50},
                },
            },
        )
        self.assertEqual(write_denied_mcp.status_code, 403)

        # User B with orders:write creates own order with same idempotency_key -> no cross-tenant leak
        user_b_rw = self._complete_oauth_login("user-b-rw-pkce-verifier-string-12345678901234")
        user_b_rw_headers = {"Authorization": f"Bearer {user_b_rw['access_token']}"}
        create_b = self.client.post(
            "/api/v1/orders",
            headers=user_b_rw_headers,
            json={
                "customer_name": "用户B客户",
                "item_summary": "B的订单",
                "amount": 200,
                "idempotency_key": "shared-idem",
            },
        )
        self.assertEqual(create_b.status_code, 201)
        self.assertNotEqual(create_b.json()["order_id"], order_a_id)

        # User B cannot cancel User A's order
        cancel_a_by_b = self.client.post(
            f"/api/v1/orders/{order_a_id}/cancel",
            headers=user_b_rw_headers,
            json={"reason": "越权测试", "confirm": True},
        )
        self.assertEqual(cancel_a_by_b.status_code, 404)

    def test_oauth_adversarial_errors(self) -> None:
        # Unknown scope rejected
        _, challenge = _pkce_pair("adversarial-pkce-verifier-string-1234567890123")
        bad_scope = self.client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "qwenwork",
                "redirect_uri": "qwenwork-cn://mcp-oauth",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": "admin:all",
            },
        )
        self.assertEqual(bad_scope.status_code, 400)

        # POST /oauth/authorize disabled in dingtalk mode
        self.assertEqual(self.client.post("/oauth/authorize", data={}).status_code, 403)

        # Non-ASCII code_verifier must return 400 invalid_request, NOT 500
        auth_resp = self.client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "qwenwork",
                "redirect_uri": "qwenwork-cn://mcp-oauth",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
            follow_redirects=False,
        )
        upstream_state = parse_qs(urlparse(auth_resp.headers["location"]).query)["state"][0]
        cb_resp = self.client.get(
            "/oauth/dingtalk/callback",
            params={"authCode": "dt-code-1", "state": upstream_state},
            follow_redirects=False,
        )
        mcp_code = parse_qs(urlparse(cb_resp.headers["location"]).query)["code"][0]

        non_ascii_token = self.client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": mcp_code,
                "client_id": "qwenwork",
                "redirect_uri": "qwenwork-cn://mcp-oauth",
                "code_verifier": "非ASCII字符verifier-123456789012345678901234567890",
            },
        )
        self.assertEqual(non_ascii_token.status_code, 400)
        self.assertEqual(non_ascii_token.json()["error"], "invalid_request")

        # Malformed JSON on /oauth/token -> 400 invalid_request
        bad_json_token = self.client.post(
            "/oauth/token",
            content="[1,2]",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(bad_json_token.status_code, 400)
        self.assertEqual(bad_json_token.json()["error"], "invalid_request")

        # Refresh token cannot be used as Bearer access token, and wrong issuer is rejected
        tokens = self._complete_oauth_login("valid-pkce-verifier-string-12345678901234567")
        self.assertEqual(
            self.client.get(
                "/api/v1/me",
                headers={"Authorization": f"Bearer {tokens['refresh_token']}"},
            ).status_code,
            401,
        )
        wrong_iss = create_signed_token(
            {
                "iss": "https://evil.example.com",
                "sub": "attacker",
                "token_type": "access_token",
                "exp": int(time.time()) + 3600,
            },
            self.settings.oauth_signing_secret,
        )
        self.assertEqual(
            self.client.get("/api/v1/me", headers={"Authorization": f"Bearer {wrong_iss}"}).status_code,
            401,
        )

        # DingTalk network error redirects cleanly without 500
        self.fake_dt.fail_network = True
        auth_resp2 = self.client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "qwenwork",
                "redirect_uri": "qwenwork-cn://mcp-oauth",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "s1",
            },
            follow_redirects=False,
        )
        upstream_state2 = parse_qs(urlparse(auth_resp2.headers["location"]).query)["state"][0]
        err_cb = self.client.get(
            "/oauth/dingtalk/callback",
            params={"authCode": "dt-code-fail", "state": upstream_state2},
            follow_redirects=False,
        )
        self.assertEqual(err_cb.status_code, 302)
        err_qs = parse_qs(urlparse(err_cb.headers["location"]).query)
        self.assertEqual(err_qs["error"][0], "server_error")
        self.assertEqual(err_qs["state"][0], "s1")


class TestLocalDemoOAuthFallback(unittest.TestCase):
    def setUp(self) -> None:
        settings = Settings(
            auth_mode="oauth",
            oauth_idp_mode="demo",
            base_url="https://api.example.com",
            oauth_signing_secret=secrets.token_urlsafe(32),
        )
        self.client = TestClient(create_app(settings))

    def test_demo_oauth_consent_and_deny_flow(self) -> None:
        verifier, challenge = _pkce_pair("demo-pkce-verifier-string-0987654321-abcdefg")
        redirect_uri = "https://nango.qwenwork.cn/oauth/callback"

        consent = self.client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "qwenwork",
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "demo-state",
            },
        )
        self.assertEqual(consent.status_code, 200)

        deny = self.client.post(
            "/oauth/authorize",
            data={
                "response_type": "code",
                "client_id": "qwenwork",
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "demo-state",
                "subject": "alice@example.com",
                "decision": "deny",
            },
            follow_redirects=False,
        )
        self.assertEqual(deny.status_code, 302)
        self.assertEqual(parse_qs(urlparse(deny.headers["location"]).query)["error"][0], "access_denied")

        approve = self.client.post(
            "/oauth/authorize",
            data={
                "response_type": "code",
                "client_id": "qwenwork",
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "demo-state",
                "subject": "alice@example.com",
                "decision": "approve",
            },
            follow_redirects=False,
        )
        code = parse_qs(urlparse(approve.headers["location"]).query)["code"][0]
        token_resp = self.client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": "qwenwork",
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        self.assertEqual(token_resp.status_code, 200)


class TestStartupAndConfigValidation(unittest.TestCase):
    def test_empty_env_csv_fails_closed_and_prod_blocks_defaults(self) -> None:
        with patch.dict(os.environ, {"AUTH_MODE": "api_key", "API_KEYS": ""}, clear=False):
            settings = Settings.from_env()
            self.assertEqual(settings.api_keys, ())
            with self.assertRaises(ValueError):
                settings.validate_startup()

        # Non-local BASE_URL blocks default secret & missing DingTalk credentials
        with self.assertRaises(ValueError):
            Settings(
                auth_mode="oauth",
                oauth_idp_mode="demo",
                base_url="https://prod.mycorp.com",
            ).validate_startup()

        with self.assertRaises(ValueError):
            Settings(
                auth_mode="oauth",
                oauth_idp_mode="dingtalk",
                base_url="https://prod.mycorp.com",
                oauth_signing_secret=secrets.token_urlsafe(32),
            ).validate_startup()

        # Localhost allows quickstart without raising
        Settings(auth_mode="oauth", base_url="http://localhost:8000").validate_startup()

    def test_dingtalk_network_exception_wrapped(self) -> None:
        settings = Settings(
            auth_mode="oauth",
            dingtalk_client_id="cid",
            dingtalk_client_secret="csec",
        )

        class BrokenTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                raise httpx.ConnectError("connection refused", request=request)

        import asyncio

        async def _run() -> None:
            async with httpx.AsyncClient(transport=BrokenTransport()) as http_client:
                dt = DingTalkOAuthClient(settings, http_client=http_client)
                with self.assertRaises(DingTalkAuthError):
                    await dt.exchange_code("abc")

        asyncio.run(_run())


class TestConnectorPackaging(unittest.TestCase):
    def test_package_all_three_modes(self) -> None:
        project_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmpdir:
            for mode in ("none", "api_key", "oauth"):
                out_zip = Path(tmpdir) / f"{mode}.zip"
                build_connector_zip(
                    source_dir=project_root / "connector-configs" / mode,
                    output_zip=out_zip,
                    override_url="https://demo.mycorp.com/mcp",
                    override_provider_name="Demo Corp",
                )
                with zipfile.ZipFile(out_zip, "r") as zf:
                    names = set(zf.namelist())
                    self.assertIn("connector.json", names)
                    self.assertIn(".mcp.json", names)
                    if mode == "api_key":
                        self.assertIn("credential-config.json", names)
                    mcp = json.loads(zf.read(".mcp.json").decode("utf-8"))
                    connector = json.loads(zf.read("connector.json").decode("utf-8"))
                    server_key = connector["server_key"]
                    self.assertIn(server_key, mcp["mcpServers"])
                    self.assertEqual(mcp["mcpServers"][server_key]["auth_type"], mode)

    def test_packaging_rejects_placeholders_and_invalid_configs(self) -> None:
        project_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmpdir:
            # Default placeholder provider_name & api.example.com URL rejected
            with self.assertRaises(ValueError):
                build_connector_zip(
                    source_dir=project_root / "connector-configs" / "oauth",
                    output_zip=Path(tmpdir) / "fail.zip",
                )

            # Dry-run with allow_placeholders=True succeeds
            build_connector_zip(
                source_dir=project_root / "connector-configs" / "oauth",
                output_zip=Path(tmpdir) / "dryrun.zip",
                allow_placeholders=True,
            )

        # Mismatched server_key with override_url must not crash with KeyError
        errors = validate_configs(
            connector={
                "server_key": "key-a",
                "display_name": "A",
                "display_name_cn": "A",
                "description": "desc",
                "version": "1.0.0",
                "provider_name": "Acme",
                "category_code": "developer_tools",
            },
            mcp={
                "mcpServers": {
                    "key-b": {
                        "type": "http",
                        "url": "http://insecure.mycorp.com/mcp",
                        "headers": {"X-Bad": "1"},
                        "auth_type": "api_key",
                    }
                }
            },
            credential_config={"fields": [{"key": "k", "display_name": "K"}], "headers": [{"name": "X-K", "value_template": "{missing}"}]},
        )
        self.assertTrue(any("must exactly match" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
