"""Shared business service layer used by both RESTful endpoints and MCP tools."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from threading import Lock

from app.models import Order, OrderCreateRequest, OrderStatus

logger = logging.getLogger(__name__)


class OrderNotFoundError(Exception):
    """Raised when an order does not exist."""


class OrderValidationError(Exception):
    """Raised when a business rule or confirmation check fails."""


class OrderService:
    """In-memory order store with idempotent create, tenant scoping, and safe cancellation.

    Replace this class with your database or upstream HTTP client in production.
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._seq = 3
        self._idempotency_index: dict[tuple[str, str], str] = {}
        now = datetime.now(timezone.utc)
        self._orders: dict[str, Order] = {
            "ORD-2026-0001": Order(
                order_id="ORD-2026-0001",
                customer_name="张明",
                item_summary="企业级连接器年度订阅 x 1",
                amount=2999.00,
                currency="CNY",
                status="paid",
                created_by="seed",
                updated_at=now,
            ),
            "ORD-2026-0002": Order(
                order_id="ORD-2026-0002",
                customer_name="李华",
                item_summary="API 流量包 100 万次 x 2",
                amount=800.00,
                currency="CNY",
                status="shipped",
                created_by="seed",
                updated_at=now,
            ),
            "ORD-2026-0003": Order(
                order_id="ORD-2026-0003",
                customer_name="王芳",
                item_summary="专属技术支持服务（季度）",
                amount=4500.00,
                currency="CNY",
                status="pending",
                created_by="seed",
                updated_at=now,
            ),
        }

    def get_order(self, order_id: str, *, owner: str | None = None) -> Order | None:
        with self._lock:
            order = self._orders.get(order_id.strip())
            if not order:
                return None
            if owner is not None and order.created_by != owner:
                return None
            return order

    def list_orders(
        self,
        *,
        status: OrderStatus | None = None,
        customer_name: str | None = None,
        limit: int = 20,
        owner: str | None = None,
    ) -> list[Order]:
        clamped_limit = max(1, min(limit, 100))
        with self._lock:
            results = list(self._orders.values())
        if owner is not None:
            results = [o for o in results if o.created_by == owner]
        if status:
            results = [o for o in results if o.status == status]
        if customer_name:
            needle = customer_name.strip().lower()
            if needle:
                results = [o for o in results if needle in o.customer_name.lower()]
        results.sort(key=lambda o: o.order_id, reverse=True)
        return results[:clamped_limit]

    def create_order(
        self,
        req: OrderCreateRequest,
        *,
        created_by: str,
        scope_owner: str | None = None,
    ) -> tuple[Order, bool]:
        """Create a new order. Returns (order, created_new) for idempotency visibility."""
        tenant_bucket = scope_owner if scope_owner is not None else "__shared__"
        with self._lock:
            if req.idempotency_key:
                idem_key = (tenant_bucket, req.idempotency_key)
                existing_id = self._idempotency_index.get(idem_key)
                if existing_id and existing_id in self._orders:
                    return self._orders[existing_id], False

            self._seq += 1
            now = datetime.now(timezone.utc)
            order_id = f"ORD-{now.year}-{self._seq:04d}"
            order = Order(
                order_id=order_id,
                customer_name=req.customer_name.strip(),
                item_summary=req.item_summary.strip(),
                amount=round(req.amount, 2),
                currency=req.currency.upper(),
                status="pending",
                created_by=created_by,
                updated_at=now,
            )
            self._orders[order_id] = order
            if req.idempotency_key:
                self._idempotency_index[(tenant_bucket, req.idempotency_key)] = order_id
            logger.info("Created order %s by principal=%s", order_id, created_by)
            return order, True

    def cancel_order(
        self,
        order_id: str,
        *,
        reason: str,
        confirm: bool,
        owner: str | None = None,
    ) -> tuple[Order, bool]:
        """Cancel an order safely. Returns (order, changed)."""
        if not confirm:
            raise OrderValidationError(
                "Cancellation requires confirm=true to prevent accidental write operations."
            )
        clean_reason = reason.strip()
        if not clean_reason:
            raise OrderValidationError("Cancellation reason must not be empty.")

        with self._lock:
            order = self._orders.get(order_id.strip())
            if not order or (owner is not None and order.created_by != owner):
                raise OrderNotFoundError(f"Order '{order_id}' not found.")
            if order.status == "cancelled":
                return order, False
            if order.status == "completed":
                raise OrderValidationError(
                    f"Order '{order_id}' is already completed and cannot be cancelled."
                )
            updated = order.model_copy(
                update={
                    "status": "cancelled",
                    "cancel_reason": clean_reason,
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            self._orders[order.order_id] = updated
            logger.info("Cancelled order %s owner=%s", order.order_id, owner or "shared")
            return updated, True
