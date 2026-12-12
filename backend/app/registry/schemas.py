"""Pydantic schemas for Agent, Tool, and Permission registry endpoints."""

import re
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_OP_RE = re.compile(r"^[a-z0-9][a-z0-9_:-]*$")


class AgentOut(BaseModel):
    """Public agent representation (never exposes api_key_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    slug: str
    description: str
    is_active: bool
    key_prefix: str
    created_at: datetime
    updated_at: datetime


class AgentListResponse(BaseModel):
    items: list[AgentOut]


class AgentCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    slug: str = Field(..., min_length=1, max_length=64)
    description: str = Field(default="", max_length=1000)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("Agent name must not be blank")
        return stripped

    @field_validator("slug")
    @classmethod
    def validate_slug(cls, v: str) -> str:
        stripped = v.strip()
        if not _SLUG_RE.match(stripped):
            raise ValueError(
                "Slug must start with lowercase alphanumeric and contain only [a-z0-9_-]"
            )
        return stripped


class AgentCreateResponse(BaseModel):
    agent: AgentOut
    raw_credential: str


class AgentStatusUpdateRequest(BaseModel):
    is_active: bool


class AgentStatusUpdateResponse(BaseModel):
    agent: AgentOut
    permission_change_id: UUID


class AgentRotateCredentialResponse(BaseModel):
    agent: AgentOut
    raw_credential: str


class ToolOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    key: str
    name: str
    description: str
    operations: list[str]
    is_active: bool
    is_builtin: bool


class ToolListResponse(BaseModel):
    items: list[ToolOut]


class ToolCreateRequest(BaseModel):
    key: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)
    operations: list[str] = Field(..., min_length=1)

    @field_validator("key")
    @classmethod
    def validate_key(cls, v: str) -> str:
        stripped = v.strip()
        if not _SLUG_RE.match(stripped):
            raise ValueError(
                "Tool key must start with lowercase alphanumeric and contain only [a-z0-9_-]"
            )
        return stripped

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("Tool name must not be blank")
        return stripped

    @field_validator("operations")
    @classmethod
    def validate_operations(cls, v: list[str]) -> list[str]:
        deduped: list[str] = []
        seen: set[str] = set()
        for raw_op in v:
            op = raw_op.strip()
            if not _OP_RE.match(op):
                raise ValueError(
                    f"Operation '{raw_op}' must start with lowercase alphanumeric "
                    "and contain only [a-z0-9_:-]"
                )
            if op not in seen:
                seen.add(op)
                deduped.append(op)
        if not deduped:
            raise ValueError("At least one valid operation is required")
        return deduped


class ToolCreateResponse(BaseModel):
    tool: ToolOut


class PermissionOut(BaseModel):
    id: UUID
    agent_id: UUID
    agent_slug: str
    tool_key: str
    operation: str
    scope: Literal["*", "internal", "external"]
    decision: Literal["ALLOW", "BLOCK", "HOLD"]
    updated_at: datetime


class PermissionListResponse(BaseModel):
    items: list[PermissionOut]


class PermissionUpsertRequest(BaseModel):
    agent_id: UUID
    tool_key: str = Field(..., min_length=1, max_length=64)
    operation: str = Field(..., min_length=1, max_length=64)
    scope: Literal["*", "internal", "external"]
    decision: Literal["ALLOW", "BLOCK", "HOLD"]

    @field_validator("tool_key", "operation")
    @classmethod
    def validate_non_blank_stripped(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("Field must not be blank")
        return stripped


class PermissionChangeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    actor_user_id: UUID | None
    actor_username: str
    change_type: str
    agent_id: UUID | None
    agent_slug: str
    tool_key: str
    operation: str
    scope: str
    old_decision: str | None
    new_decision: str
    canonical_hash: str
    created_at: datetime


class ChainRecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    record_type: str
    target_id: UUID
    record_id_hex: str
    payload_hash_hex: str
    status: str
    attempts: int
    tx_hash: str | None
    block_number: int | None
    on_chain_timestamp: int | None
    contract_address: str | None
    last_error: str | None
    created_at: datetime
    confirmed_at: datetime | None


class PermissionUpsertResponse(BaseModel):
    permission: PermissionOut
    permission_change: PermissionChangeOut
    chain_record: ChainRecordOut
