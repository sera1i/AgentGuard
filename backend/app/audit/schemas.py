"""Schemas for audit/verification APIs."""

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel


class RequestLogOut(BaseModel):
    id: UUID
    request_id: UUID | None = None
    agent_id: UUID | None = None
    agent_slug: str
    tool_id: UUID | None = None
    tool_key: str
    tool: str | None = None
    operation: str
    scope: str
    decision: str
    reason: str
    policy_decision_ms: float
    ai_explanation: str | None = None
    ai_status: str
    payload: dict[str, Any]
    tool_result: dict[str, Any] | None = None
    canonical_hash: str
    created_at: datetime
    timestamp: datetime | None = None
    chain_status: str | None = None


class AuditLogListResponse(BaseModel):
    items: list[RequestLogOut]


class VerifyResponse(BaseModel):
    record_type: Literal["REQUEST_LOG", "PERMISSION_CHANGE"]
    target_id: str
    request_id: str | None = None
    permission_change_id: str | None = None
    verified: bool
    status: str
    computed_hash: str | None = None
    on_chain_hash: str | None = None
    tx_hash: str | None = None
    on_chain_timestamp: int | None = None
    contract_address: str | None = None
    reason: str | None = None


class PermissionChangeListResponse(BaseModel):
    items: list[dict[str, Any]]


class ChainStatusResponse(BaseModel):
    mode: str
    contract_address: str | None = None
    pending_count: int
    confirmed_count: int
    failed_count: int
    total_count: int


class ComplianceSummaryResponse(BaseModel):
    framework: str
    retention_days_target: int
    incident_reporting_hours: int
    on_chain_pii_stored: bool
    llm_override_allowed: bool
    password_and_key_hashing: str
    ai_mode: str
    chain_mode: str
    total_request_logs: int
    total_chain_records: int
