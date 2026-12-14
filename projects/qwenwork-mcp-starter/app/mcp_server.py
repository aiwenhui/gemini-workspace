"""Streamable HTTP MCP Server endpoint (/mcp) following JSON-RPC 2.0 & QwenWork guidelines."""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from app.auth import AuthPrincipal, ensure_scopes, require_auth
from app.config import Settings
from app.models import (
    JsonRpcRequest,
    McpCancelOrderArgs,
    McpCreateOrderArgs,
    McpGetOrderArgs,
    McpListOrdersArgs,
)
from app.service import OrderNotFoundError, OrderService, OrderValidationError

logger = logging.getLogger(__name__)
router = APIRouter(tags=["MCP Server"])

MCP_PROTOCOL_VERSION = "2025-03-26"

_TOOL_REQUIRED_SCOPE = {
    "get_order": "orders:read",
    "list_orders": "orders:read",
    "create_order": "orders:write",
    "cancel_order": "orders:write",
}

TOOLS_CATALOG: list[dict[str, Any]] = [
    {
        "name": "get_order",
        "description": (
            "按订单编号查询单笔订单的状态、金额、客户名称与更新时间。"
            "适用场景：用户提供了明确订单号（如 ORD-2026-0001）并需要查看详情。"
            "未找到订单时返回 found=false 的明确业务结果。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {
                    "type": "string",
                    "description": "订单编号，例如 ORD-2026-0001",
                }
            },
            "required": ["order_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
        },
    },
    {
        "name": "list_orders",
        "description": (
            "按订单状态或客户姓名关键词筛选订单列表。"
            "适用场景：查看待支付/已发货订单，或按客户名检索历史订单。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": ["pending", "paid", "shipped", "completed", "cancelled"],
                    "description": "可选，按订单状态筛选",
                },
                "customer_name": {
                    "type": "string",
                    "description": "可选，按客户名称模糊匹配",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 20,
                    "description": "返回条数上限（1-100，默认 20）",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
        },
    },
    {
        "name": "create_order",
        "description": (
            "创建一笔新订单（写操作）。支持传入 idempotency_key 保证重试幂等性，"
            "相同 idempotency_key 不会重复下单。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "customer_name": {"type": "string", "description": "客户名称"},
                "item_summary": {"type": "string", "description": "商品或服务摘要"},
                "amount": {"type": "number", "exclusiveMinimum": 0, "description": "订单金额（大于 0）"},
                "currency": {
                    "type": "string",
                    "default": "CNY",
                    "description": "三位币种代码，默认 CNY",
                },
                "idempotency_key": {
                    "type": "string",
                    "description": "可选幂等键，重复提交同一幂等键将返回已创建的原订单",
                },
            },
            "required": ["customer_name", "item_summary", "amount"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
        },
    },
    {
        "name": "cancel_order",
        "description": (
            "取消指定订单（不可逆写操作）。调用前需获得用户明确确认，并将 confirm 设为 true；"
            "若订单已取消则幂等返回当前状态；已完成订单不可取消。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "string", "description": "待取消的订单编号"},
                "reason": {"type": "string", "description": "取消原因"},
                "confirm": {
                    "type": "boolean",
                    "description": "用户确认标志，必须为 true 才会执行取消",
                },
            },
            "required": ["order_id", "reason", "confirm"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
        },
    },
]


def _validate_mcp_origin(request: Request, settings: Settings) -> None:
    """Validate browser Origin header on /mcp to mitigate DNS rebinding attacks."""
    origin = request.headers.get("origin")
    if not origin:
        return
    normalized = origin.rstrip("/").lower()
    allowed = {o.rstrip("/").lower() for o in settings.mcp_allowed_origins if o}
    if settings.base_origin:
        allowed.add(settings.base_origin)
    if normalized in allowed:
        return
    if settings.is_local_base_url:
        hostname = (urlparse(normalized).hostname or "").lower()
        if hostname in {"localhost", "127.0.0.1", "::1"}:
            return
    logger.warning("Rejected MCP request from disallowed Origin: %s", origin)
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Origin not allowed",
    )


def _rpc_result_dict(req_id: str | int | None, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error_dict(req_id: str | int | None, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_response(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "structuredContent": payload,
        "isError": is_error,
    }


def _execute_tool(
    tool_name: str,
    arguments: dict[str, Any],
    service: OrderService,
    principal: AuthPrincipal,
) -> dict[str, Any]:
    owner = principal.owner_scope

    if tool_name == "get_order":
        try:
            args = McpGetOrderArgs(**arguments)
        except ValidationError as exc:
            return _tool_response(
                {"error": "Invalid parameters for get_order", "details": exc.errors()},
                is_error=True,
            )
        order = service.get_order(args.order_id, owner=owner)
        if not order:
            return _tool_response(
                {
                    "found": False,
                    "order_id": args.order_id,
                    "message": f"未找到编号为 {args.order_id} 的订单。",
                },
                is_error=False,
            )
        return _tool_response(
            {
                "found": True,
                "order": order.model_dump(mode="json"),
            },
            is_error=False,
        )

    if tool_name == "list_orders":
        try:
            args = McpListOrdersArgs(**arguments)
        except ValidationError as exc:
            return _tool_response(
                {"error": "Invalid parameters for list_orders", "details": exc.errors()},
                is_error=True,
            )
        orders = service.list_orders(
            status=args.status,
            customer_name=args.customer_name,
            limit=args.limit,
            owner=owner,
        )
        return _tool_response(
            {
                "total": len(orders),
                "items": [o.model_dump(mode="json") for o in orders],
            },
            is_error=False,
        )

    if tool_name == "create_order":
        try:
            req = McpCreateOrderArgs(**arguments)
        except ValidationError as exc:
            return _tool_response(
                {"error": "Invalid parameters for create_order", "details": exc.errors()},
                is_error=True,
            )
        order, created_new = service.create_order(
            req,
            created_by=principal.subject,
            scope_owner=owner,
        )
        return _tool_response(
            {
                "created": created_new,
                "idempotent_replay": not created_new,
                "order": order.model_dump(mode="json"),
            },
            is_error=False,
        )

    if tool_name == "cancel_order":
        try:
            args = McpCancelOrderArgs(**arguments)
        except ValidationError as exc:
            return _tool_response(
                {"error": "Invalid parameters for cancel_order", "details": exc.errors()},
                is_error=True,
            )
        try:
            order, changed = service.cancel_order(
                args.order_id,
                reason=args.reason,
                confirm=args.confirm,
                owner=owner,
            )
        except OrderNotFoundError as exc:
            return _tool_response({"found": False, "message": str(exc)}, is_error=False)
        except OrderValidationError as exc:
            return _tool_response({"error": str(exc)}, is_error=True)
        return _tool_response(
            {
                "cancelled": True,
                "changed": changed,
                "order": order.model_dump(mode="json"),
            },
            is_error=False,
        )

    return _tool_response({"error": f"Unknown tool: {tool_name}"}, is_error=True)


def _process_rpc_item(
    raw_item: Any,
    settings: Settings,
    service: OrderService,
    principal: AuthPrincipal,
    *,
    in_batch: bool = False,
) -> dict[str, Any] | None:
    if not isinstance(raw_item, dict):
        return _rpc_error_dict(None, -32600, "Invalid Request: JSON-RPC item must be an object.")

    raw_id = raw_item.get("id")
    safe_id = raw_id if isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool) else None
    has_id = "id" in raw_item

    try:
        rpc = JsonRpcRequest(**raw_item)
    except ValidationError:
        if not has_id and isinstance(raw_item.get("method"), str) and raw_item["method"].startswith("notifications/"):
            return None
        return _rpc_error_dict(safe_id, -32600, "Invalid Request")

    is_notification = (not has_id) or rpc.method.startswith("notifications/")

    if rpc.method == "initialize":
        if in_batch:
            return _rpc_error_dict(rpc.id, -32600, "initialize must not be part of a batch request.")
        return _rpc_result_dict(
            rpc.id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": settings.server_key,
                    "version": settings.app_version,
                },
            },
        )

    if is_notification:
        return None

    if rpc.method == "ping":
        return _rpc_result_dict(rpc.id, {})

    if rpc.method == "tools/list":
        return _rpc_result_dict(rpc.id, {"tools": TOOLS_CATALOG})

    if rpc.method == "tools/call":
        params = rpc.params
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            return _rpc_error_dict(rpc.id, -32602, "Invalid params: 'params' must be an object.")

        tool_name = params.get("name")
        raw_arguments = params.get("arguments")
        if raw_arguments is None:
            arguments: dict[str, Any] = {}
        elif isinstance(raw_arguments, dict):
            arguments = raw_arguments
        else:
            return _rpc_error_dict(
                rpc.id,
                -32602,
                "Invalid params: 'arguments' must be an object.",
            )

        if not isinstance(tool_name, str):
            return _rpc_error_dict(
                rpc.id,
                -32602,
                "Invalid params: 'name' (string) is required.",
            )

        required_scope = _TOOL_REQUIRED_SCOPE.get(tool_name)
        if not required_scope:
            return _rpc_error_dict(rpc.id, -32602, f"Unknown tool: {tool_name}")

        ensure_scopes(principal, settings, required_scope)
        result = _execute_tool(tool_name, arguments, service, principal)
        return _rpc_result_dict(rpc.id, result)

    return _rpc_error_dict(rpc.id, -32601, f"Method not found: {rpc.method}")


@router.post("/mcp")
async def mcp_endpoint(
    request: Request,
    principal: AuthPrincipal = Depends(require_auth),
) -> Response:
    """Handle MCP Streamable HTTP JSON-RPC 2.0 requests (single & batch)."""
    settings: Settings = request.app.state.settings
    service: OrderService = request.app.state.order_service
    _validate_mcp_origin(request, settings)

    try:
        raw_payload = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content=_rpc_error_dict(None, -32700, "Parse error: invalid JSON payload"),
        )

    if isinstance(raw_payload, list):
        if not raw_payload:
            return JSONResponse(
                status_code=400,
                content=_rpc_error_dict(None, -32600, "Invalid Request: empty batch"),
            )
        responses = [
            resp
            for item in raw_payload
            if (resp := _process_rpc_item(item, settings, service, principal, in_batch=True))
            is not None
        ]
        if not responses:
            return Response(status_code=status.HTTP_202_ACCEPTED)
        return JSONResponse(content=responses)

    resp = _process_rpc_item(raw_payload, settings, service, principal, in_batch=False)
    if resp is None:
        return Response(status_code=status.HTTP_202_ACCEPTED)
    return JSONResponse(content=resp)


@router.get("/mcp")
def mcp_get_not_supported(
    request: Request,
    _: AuthPrincipal = Depends(require_auth),
) -> Response:
    """Stateless Streamable HTTP server does not expose a standalone SSE stream."""
    _validate_mcp_origin(request, request.app.state.settings)
    return Response(status_code=status.HTTP_405_METHOD_NOT_ALLOWED)


@router.delete("/mcp")
def mcp_delete_session(
    request: Request,
    _: AuthPrincipal = Depends(require_auth),
) -> Response:
    """Acknowledge client session termination."""
    _validate_mcp_origin(request, request.app.state.settings)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
