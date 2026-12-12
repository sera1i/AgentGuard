"""Schemas for approval queue APIs."""

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field


class ApprovalOut(BaseModel):
    id: UUID
    request_log_id: UUID
    agent_id: UUID | None = None
    agent_slug: str
    tool_key: str
    operation: str
    payload: dict[str, Any]
    status: Literal["PENDING", "APPROVED", "REJECTED"]
    ai_explanation: str | None = None
    created_at: datetime
    decided_at: datetime | None = None
    decided_by_username: str | None = None
    decision_note: str | None = None
    tool_result: dict[str, Any] | None = None


class ApprovalListResponse(BaseModel):
    items: list[ApprovalOut]


class ApprovalDecisionRequest(BaseModel):
    note: str | None = Field(default=None, max_length=2000)


class ApprovalDecisionResponse(BaseModel):
    approval: ApprovalOut
    tool_result: dict[str, Any] | None = None
    chain_record: dict[str, Any] | None = None
