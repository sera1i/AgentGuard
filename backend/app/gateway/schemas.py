"""Schemas for gateway execution and simulator."""

from typing import Any, Literal

from pydantic import BaseModel, Field


class GatewayExecuteRequest(BaseModel):
    tool_key: str = Field(..., min_length=1, max_length=64)
    operation: str = Field(..., min_length=1, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)


class GatewayExecuteResponse(BaseModel):
    request_id: str
    agent_slug: str
    tool_key: str
    operation: str
    decision: Literal["ALLOW", "BLOCK", "HOLD"]
    reason: str
    policy_decision_ms: float
    ai_status: str
    ai_explanation: str | None = None
    approval_id: str | None = None
    tool_result: dict[str, Any] | None = None
    chain_record: dict[str, Any] | None = None


class SimulatorExecuteRequest(BaseModel):
    agent_slug: str = Field(..., min_length=1, max_length=64)
    tool_key: str = Field(..., min_length=1, max_length=64)
    operation: str = Field(..., min_length=1, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)


class SimulatorExecuteResponse(GatewayExecuteResponse):
    gateway_http_status: int
