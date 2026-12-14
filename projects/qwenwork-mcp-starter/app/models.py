"""Pydantic data models shared by the RESTful API and MCP Server."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    field_validator,
)

OrderStatus = Literal["pending", "paid", "shipped", "completed", "cancelled"]


def _strip_non_empty(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty or whitespace-only.")
    return cleaned


class Order(BaseModel):
    order_id: str = Field(..., description="Unique order identifier, e.g. ORD-2026-0001")
    customer_name: str = Field(..., description="Customer display name")
    item_summary: str = Field(..., description="Brief description of ordered items")
    amount: float = Field(..., ge=0, description="Total order amount")
    currency: str = Field(default="CNY", description="ISO 4217 currency code")
    status: OrderStatus = Field(default="pending", description="Current order status")
    cancel_reason: str | None = Field(
        default=None, description="Cancellation reason if order is cancelled"
    )
    created_by: str = Field(default="system", description="Principal who created the order")
    updated_at: datetime = Field(..., description="Last update timestamp in UTC")


class OrderCreateRequest(BaseModel):
    customer_name: str = Field(..., min_length=1, max_length=100, description="Customer name")
    item_summary: str = Field(..., min_length=1, max_length=500, description="Ordered items summary")
    amount: float = Field(..., gt=0, allow_inf_nan=False, description="Positive order amount")
    currency: str = Field(
        default="CNY",
        min_length=3,
        max_length=3,
        pattern=r"^[A-Za-z]{3}$",
        description="3-letter currency code",
    )
    idempotency_key: str | None = Field(
        default=None,
        max_length=128,
        description="Optional idempotency key to prevent duplicate order creation",
    )

    @field_validator("customer_name")
    @classmethod
    def _validate_customer_name(cls, v: str) -> str:
        return _strip_non_empty(v, "customer_name")

    @field_validator("item_summary")
    @classmethod
    def _validate_item_summary(cls, v: str) -> str:
        return _strip_non_empty(v, "item_summary")

    @field_validator("currency")
    @classmethod
    def _normalize_currency(cls, v: str) -> str:
        return v.upper()

    @field_validator("idempotency_key")
    @classmethod
    def _normalize_idempotency_key(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        return cleaned or None


class OrderCancelRequest(BaseModel):
    reason: str = Field(..., min_length=1, max_length=300, description="Cancellation reason")
    confirm: StrictBool = Field(
        default=False,
        description="Must be true to confirm the irreversible cancellation action",
    )

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, v: str) -> str:
        return _strip_non_empty(v, "reason")


class McpGetOrderArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    order_id: StrictStr = Field(..., min_length=1, max_length=128)

    @field_validator("order_id")
    @classmethod
    def _validate_order_id(cls, v: str) -> str:
        return _strip_non_empty(v, "order_id")


class McpListOrdersArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: OrderStatus | None = None
    customer_name: StrictStr | None = Field(default=None, max_length=100)
    limit: StrictInt = Field(default=20, ge=1, le=100)


class McpCreateOrderArgs(OrderCreateRequest):
    model_config = ConfigDict(extra="forbid")


class McpCancelOrderArgs(OrderCancelRequest):
    model_config = ConfigDict(extra="forbid")

    order_id: StrictStr = Field(..., min_length=1, max_length=128)

    @field_validator("order_id")
    @classmethod
    def _validate_order_id(cls, v: str) -> str:
        return _strip_non_empty(v, "order_id")


class OrderListResponse(BaseModel):
    total: int
    items: list[Order]


class OrderLookupResponse(BaseModel):
    found: bool
    order: Order | None = None
    message: str


class JsonRpcRequest(BaseModel):
    jsonrpc: Literal["2.0"]
    id: StrictStr | StrictInt | None = None
    method: StrictStr = Field(..., min_length=1)
    params: dict[str, Any] | None = None
