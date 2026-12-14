"""Traditional RESTful API sharing the same service layer and auth middleware as MCP."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.auth import AuthPrincipal, require_auth, require_scopes
from app.models import (
    Order,
    OrderCancelRequest,
    OrderCreateRequest,
    OrderListResponse,
    OrderStatus,
)
from app.service import OrderNotFoundError, OrderService, OrderValidationError

router = APIRouter(prefix="/api/v1", tags=["RESTful API"])


def _get_service(request: Request) -> OrderService:
    return request.app.state.order_service


@router.get("/me")
def get_current_principal(principal: AuthPrincipal = Depends(require_auth)) -> dict[str, object]:
    """Return the authenticated caller identity (including DingTalk profile claims) and auth mode."""
    return {
        "auth_mode": principal.mode,
        "idp": principal.idp,
        "subject": principal.subject,
        "name": principal.name,
        "email": principal.email,
        "union_id": principal.union_id,
        "open_id": principal.open_id,
        "corp_id": principal.corp_id,
        "client_id": principal.client_id,
        "scopes": list(principal.scopes),
    }


@router.get("/orders", response_model=OrderListResponse)
def list_orders(
    request: Request,
    status_filter: OrderStatus | None = Query(default=None, alias="status"),
    customer_name: str | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    principal: AuthPrincipal = Depends(require_scopes("orders:read")),
) -> OrderListResponse:
    service = _get_service(request)
    items = service.list_orders(
        status=status_filter,
        customer_name=customer_name,
        limit=limit,
        owner=principal.owner_scope,
    )
    return OrderListResponse(total=len(items), items=items)


@router.get("/orders/{order_id}", response_model=Order)
def get_order(
    order_id: str,
    request: Request,
    principal: AuthPrincipal = Depends(require_scopes("orders:read")),
) -> Order:
    service = _get_service(request)
    order = service.get_order(order_id, owner=principal.owner_scope)
    if not order:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Order '{order_id}' not found.",
        )
    return order


@router.post("/orders", response_model=Order, status_code=status.HTTP_201_CREATED)
def create_order(
    payload: OrderCreateRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_scopes("orders:write")),
) -> Order:
    service = _get_service(request)
    order, _ = service.create_order(
        payload,
        created_by=principal.subject,
        scope_owner=principal.owner_scope,
    )
    return order


@router.post("/orders/{order_id}/cancel", response_model=Order)
def cancel_order(
    order_id: str,
    payload: OrderCancelRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_scopes("orders:write")),
) -> Order:
    service = _get_service(request)
    try:
        order, _ = service.cancel_order(
            order_id,
            reason=payload.reason,
            confirm=payload.confirm,
            owner=principal.owner_scope,
        )
        return order
    except OrderNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except OrderValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
