"""Approval queue business logic."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.chain.hashing import compute_request_log_hash
from app.db.models import Agent, Approval, ChainRecord, RequestLog, Tool, User
from app.gateway.service import evaluate_policy
from app.tools.simulated import execute_tool


def _approval_to_out(approval: Approval, log: RequestLog | None) -> dict[str, Any]:
    return {
        "id": approval.id,
        "request_log_id": approval.request_log_id,
        "agent_id": approval.agent_id,
        "agent_slug": approval.agent_slug,
        "tool_key": approval.tool_key,
        "operation": approval.operation,
        "payload": approval.frozen_payload,
        "status": approval.status,
        "ai_explanation": log.ai_explanation if log else None,
        "created_at": approval.created_at,
        "decided_at": approval.decided_at,
        "decided_by_username": approval.decided_by_username,
        "decision_note": approval.decision_note,
        "tool_result": approval.executed_result,
    }


def list_approvals(db: Session, status_filter: str | None = None) -> list[dict[str, Any]]:
    stmt = select(Approval, RequestLog).outerjoin(
        RequestLog, RequestLog.id == Approval.request_log_id
    )
    normalized = (status_filter or "").strip().upper()
    if normalized and normalized != "ALL":
        stmt = stmt.where(Approval.status == normalized)
    stmt = stmt.order_by(Approval.created_at.desc())
    rows = db.execute(stmt).all()
    return [_approval_to_out(approval, log) for approval, log in rows]


def _get_approval_or_404(db: Session, approval_id: UUID) -> Approval:
    approval = db.scalar(select(Approval).where(Approval.id == approval_id).with_for_update())
    if approval is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found")
    return approval


def _recompute_log_hash(log: RequestLog) -> str:
    return compute_request_log_hash(
        request_id=log.id,
        agent_id=log.agent_id,
        agent_slug=log.agent_slug,
        tool_id=log.tool_id,
        tool_key=log.tool_key,
        operation=log.operation,
        scope=log.scope,
        payload=log.payload,
        decision=log.decision,
        reason=log.reason,
        policy_decision_ms=log.policy_decision_ms,
        ai_explanation=log.ai_explanation,
        ai_status=log.ai_status,
        tool_result=log.tool_result,
        created_at=log.created_at,
    )


def _sync_chain_record(db: Session, log: RequestLog) -> ChainRecord | None:
    record = db.scalar(
        select(ChainRecord)
        .where(
            ChainRecord.record_type == "REQUEST_LOG",
            ChainRecord.target_id == log.id,
        )
        .with_for_update()
    )
    if record is None:
        return None
    if record.status != "CONFIRMED":
        record.payload_hash_hex = log.canonical_hash
    return record


def _serialize_chain_record(record: ChainRecord | None) -> dict[str, Any] | None:
    if record is None:
        return None
    return {
        "id": str(record.id),
        "record_type": record.record_type,
        "target_id": str(record.target_id),
        "record_id_hex": record.record_id_hex,
        "payload_hash_hex": record.payload_hash_hex,
        "status": record.status,
        "attempts": record.attempts,
        "tx_hash": record.tx_hash,
        "last_error": record.last_error,
    }


def decide_approval(
    db: Session,
    *,
    approval_id: UUID,
    approve: bool,
    actor: User,
    note: str | None,
) -> dict[str, Any]:
    approval = _get_approval_or_404(db, approval_id)
    if approval.status != "PENDING":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Approval already decided")

    log = db.get(RequestLog, approval.request_log_id)
    now = datetime.now(UTC)
    approval.decided_at = now
    approval.decided_by_user_id = actor.id
    approval.decided_by_username = actor.username
    approval.decision_note = note

    tool_result: dict[str, Any] | None = None
    if approve:
        agent = db.get(Agent, approval.agent_id)
        if agent is None or not agent.is_active:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Agent '{approval.agent_slug}' is disabled",
            )
        tool = db.scalar(select(Tool).where(Tool.key == approval.tool_key))
        if tool is None or not tool.is_active:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Tool '{approval.tool_key}' is inactive",
            )
        policy = evaluate_policy(
            db,
            agent=agent,
            tool_key=approval.tool_key,
            operation=approval.operation,
            payload=approval.frozen_payload,
        )
        if policy.decision == "BLOCK":
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=policy.reason)

        tool_result = execute_tool(approval.tool_key, approval.operation, approval.frozen_payload)
        approval.status = "APPROVED"
        approval.executed_result = tool_result
    else:
        approval.status = "REJECTED"
        approval.executed_result = None

    chain_record: ChainRecord | None = None
    if log is not None:
        chain_record = _sync_chain_record(db, log)
        # Only fold tool_result into the RequestLog hash if the record has not yet
        # been immutably anchored on-chain.
        if chain_record is None or chain_record.status != "CONFIRMED":
            if approve:
                log.tool_result = tool_result
            log.canonical_hash = _recompute_log_hash(log)
            if chain_record is not None:
                chain_record.payload_hash_hex = log.canonical_hash

    db.commit()
    db.refresh(approval)
    if log is not None:
        db.refresh(log)
    if chain_record is not None:
        db.refresh(chain_record)
    return {
        "approval": _approval_to_out(approval, log),
        "tool_result": tool_result,
        "chain_record": _serialize_chain_record(chain_record),
    }
