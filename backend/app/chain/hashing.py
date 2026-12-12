"""Deterministic canonical SHA-256 hashing and bytes32 record ID derivation."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID


def format_utc_iso(dt: datetime) -> str:
    """Format a datetime as UTC ISO-8601 with microsecond precision matching TIMESTAMPTZ."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat(timespec="microseconds")


def compute_canonical_hash(payload: dict[str, Any]) -> str:
    """Compute a 0x-prefixed 64-hex SHA-256 digest of canonically serialized JSON."""
    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return f"0x{hashlib.sha256(serialized.encode('utf-8')).hexdigest()}"


def derive_record_id_hex(record_type: str, target_id: UUID) -> str:
    """Derive deterministic bytes32 recordId: sha256(f'{record_type}:{target_id}')."""
    digest = hashlib.sha256(f"{record_type}:{target_id}".encode()).hexdigest()
    return f"0x{digest}"


def compute_permission_change_hash(
    *,
    change_id: UUID,
    actor_user_id: UUID | None,
    actor_username: str,
    change_type: str,
    agent_id: UUID | None,
    agent_slug: str,
    tool_key: str,
    operation: str,
    scope: str,
    old_decision: str | None,
    new_decision: str,
    created_at: datetime,
) -> str:
    """Compute canonical SHA-256 hash for a PermissionChange audit record."""
    return compute_canonical_hash(
        {
            "id": str(change_id),
            "actor_user_id": str(actor_user_id) if actor_user_id is not None else None,
            "actor_username": actor_username,
            "change_type": change_type,
            "agent_id": str(agent_id) if agent_id is not None else None,
            "agent_slug": agent_slug,
            "tool_key": tool_key,
            "operation": operation,
            "scope": scope,
            "old_decision": old_decision,
            "new_decision": new_decision,
            "created_at": format_utc_iso(created_at),
        }
    )


def compute_request_log_hash(
    *,
    request_id: UUID,
    agent_id: UUID | None,
    agent_slug: str,
    tool_id: UUID | None,
    tool_key: str,
    operation: str,
    scope: str,
    payload: dict[str, Any],
    decision: str,
    reason: str,
    policy_decision_ms: float,
    ai_explanation: str | None,
    ai_status: str,
    tool_result: dict[str, Any] | None,
    created_at: datetime,
) -> str:
    """Compute canonical SHA-256 hash for a RequestLog audit record."""
    return compute_canonical_hash(
        {
            "id": str(request_id),
            "agent_id": str(agent_id) if agent_id is not None else None,
            "agent_slug": agent_slug,
            "tool_id": str(tool_id) if tool_id is not None else None,
            "tool_key": tool_key,
            "operation": operation,
            "scope": scope,
            "payload": payload,
            "decision": decision,
            "reason": reason,
            "policy_decision_ms": float(policy_decision_ms),
            "ai_explanation": ai_explanation,
            "ai_status": ai_status,
            "tool_result": tool_result,
            "created_at": format_utc_iso(created_at),
        }
    )
