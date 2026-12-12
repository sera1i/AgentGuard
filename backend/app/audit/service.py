"""Audit query and tamper verification logic."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.chain.anchor import anchor_pending_records
from app.chain.hashing import compute_permission_change_hash, compute_request_log_hash
from app.config import get_settings
from app.db.models import ChainRecord, PermissionChange, RequestLog


def _log_out(log: RequestLog, chain_status: str | None) -> dict[str, Any]:
    return {
        "id": log.id,
        "request_id": log.id,
        "agent_id": log.agent_id,
        "agent_slug": log.agent_slug,
        "tool_id": log.tool_id,
        "tool_key": log.tool_key,
        "tool": log.tool_key,
        "operation": log.operation,
        "scope": log.scope,
        "decision": log.decision,
        "reason": log.reason,
        "policy_decision_ms": log.policy_decision_ms,
        "ai_explanation": log.ai_explanation,
        "ai_status": log.ai_status,
        "payload": log.payload,
        "tool_result": log.tool_result,
        "canonical_hash": log.canonical_hash,
        "created_at": log.created_at,
        "timestamp": log.created_at,
        "chain_status": chain_status,
    }


def list_request_logs(
    db: Session,
    *,
    agent: str | None = None,
    tool: str | None = None,
    decision: str | None = None,
    chain_status: str | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    stmt = (
        select(RequestLog, ChainRecord.status)
        .outerjoin(
            ChainRecord,
            (ChainRecord.target_id == RequestLog.id) & (ChainRecord.record_type == "REQUEST_LOG"),
        )
        .order_by(RequestLog.created_at.desc())
    )
    if agent:
        stmt = stmt.where(RequestLog.agent_slug == agent)
    if tool:
        stmt = stmt.where(RequestLog.tool_key == tool)
    if decision:
        stmt = stmt.where(RequestLog.decision == decision.upper())
    if chain_status:
        stmt = stmt.where(ChainRecord.status == chain_status.upper())
    if q:
        like = f"%{q}%"
        stmt = stmt.where(
            RequestLog.agent_slug.ilike(like)
            | RequestLog.tool_key.ilike(like)
            | RequestLog.operation.ilike(like)
            | RequestLog.reason.ilike(like)
        )
    stmt = stmt.limit(max(1, min(limit, 200))).offset(max(0, offset))
    rows = db.execute(stmt).all()
    return [_log_out(log, cs) for log, cs in rows]


def list_permission_changes(db: Session) -> list[dict[str, Any]]:
    rows = list(
        db.scalars(select(PermissionChange).order_by(PermissionChange.created_at.desc()).limit(200))
    )
    return [
        {
            "id": str(r.id),
            "actor_user_id": str(r.actor_user_id) if r.actor_user_id else None,
            "actor_username": r.actor_username,
            "change_type": r.change_type,
            "agent_id": str(r.agent_id) if r.agent_id else None,
            "agent_slug": r.agent_slug,
            "tool_key": r.tool_key,
            "operation": r.operation,
            "scope": r.scope,
            "old_decision": r.old_decision,
            "new_decision": r.new_decision,
            "canonical_hash": r.canonical_hash,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


def get_chain_status(db: Session) -> dict[str, Any]:
    settings = get_settings()
    pending = (
        db.scalar(
            select(func.count()).select_from(ChainRecord).where(ChainRecord.status == "PENDING")
        )
        or 0
    )
    confirmed = (
        db.scalar(
            select(func.count()).select_from(ChainRecord).where(ChainRecord.status == "CONFIRMED")
        )
        or 0
    )
    failed = (
        db.scalar(
            select(func.count()).select_from(ChainRecord).where(ChainRecord.status == "FAILED")
        )
        or 0
    )
    total = pending + confirmed + failed
    contract_address = settings.eth_contract_address or ("0x" + "11" * 20)
    return {
        "mode": settings.eth_mode,
        "contract_address": contract_address,
        "pending_count": int(pending),
        "confirmed_count": int(confirmed),
        "failed_count": int(failed),
        "total_count": int(total),
    }


def get_compliance_summary(db: Session) -> dict[str, Any]:
    """Return live technical compliance posture aligned with DPDP/CERT-In and AI governance."""
    settings = get_settings()
    total_logs = int(db.scalar(select(func.count()).select_from(RequestLog)) or 0)
    total_chain = int(db.scalar(select(func.count()).select_from(ChainRecord)) or 0)
    return {
        "framework": "India-first (DPDP Act 2023 / CERT-In 2022) & AI Governance",
        "retention_days_target": 180,
        "incident_reporting_hours": 6,
        "on_chain_pii_stored": False,
        "llm_override_allowed": False,
        "password_and_key_hashing": "Argon2id",
        "ai_mode": settings.llm_mode,
        "chain_mode": settings.eth_mode,
        "total_request_logs": total_logs,
        "total_chain_records": total_chain,
    }


def retry_failed_chain_records(db: Session) -> dict[str, Any]:
    """Requeue FAILED records, attempt anchoring for all pending records, and report progress."""
    requeued = 0
    rows = list(db.scalars(select(ChainRecord).where(ChainRecord.status == "FAILED")))
    for row in rows:
        row.status = "PENDING"
        row.last_error = None
        requeued += 1
    db.commit()

    result = anchor_pending_records(db, limit=10000)
    chain = get_chain_status(db)
    return {
        "requeued": requeued,
        "attempted": requeued + int(result.get("processed", 0)),
        "confirmed": int(result.get("confirmed", 0)),
        "failed": int(result.get("failed", 0)),
        "still_pending": int(chain.get("pending_count", 0)),
        **chain,
    }


def _compute_for_chain_record(
    db: Session, record: ChainRecord
) -> tuple[str | None, dict[str, Any] | None]:
    if record.record_type == "REQUEST_LOG":
        log = db.get(RequestLog, record.target_id)
        if log is None:
            return None, None
        computed = compute_request_log_hash(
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
        return computed, {"request_id": str(log.id)}
    if record.record_type == "PERMISSION_CHANGE":
        change = db.get(PermissionChange, record.target_id)
        if change is None:
            return None, None
        computed = compute_permission_change_hash(
            change_id=change.id,
            actor_user_id=change.actor_user_id,
            actor_username=change.actor_username,
            change_type=change.change_type,
            agent_id=change.agent_id,
            agent_slug=change.agent_slug,
            tool_key=change.tool_key,
            operation=change.operation,
            scope=change.scope,
            old_decision=change.old_decision,
            new_decision=change.new_decision,
            created_at=change.created_at,
        )
        return computed, {"permission_change_id": str(change.id)}
    return None, None


def verify_record(db: Session, *, record_type: str, target_id: UUID) -> dict[str, Any]:
    record = db.scalar(
        select(ChainRecord).where(
            ChainRecord.record_type == record_type, ChainRecord.target_id == target_id
        )
    )
    settings = get_settings()

    # Local/tester fallback: if no chain record exists yet but target exists,
    # return a pending-like virtual response.
    if record is None:
        if record_type == "REQUEST_LOG" and db.get(RequestLog, target_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Request log not found"
            )
        if record_type == "PERMISSION_CHANGE" and db.get(PermissionChange, target_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Permission change not found"
            )
        return {
            "record_type": record_type,
            "target_id": str(target_id),
            "request_id": str(target_id) if record_type == "REQUEST_LOG" else None,
            "permission_change_id": str(target_id) if record_type == "PERMISSION_CHANGE" else None,
            "verified": False,
            "status": "PENDING",
            "computed_hash": None,
            "on_chain_hash": None,
            "tx_hash": None,
            "on_chain_timestamp": None,
            "contract_address": settings.eth_contract_address,
            "reason": "No chain record found",
        }

    computed_hash, extra = _compute_for_chain_record(db, record)
    if computed_hash is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target record not found")

    # Auto-confirm in local tester mode (no real RPC): deterministic local "on-chain" verification.
    # Records queued by the simulated RPC-outage demo must stay PENDING until an explicit retry.
    simulated_outage = (record.last_error or "").startswith("Simulated RPC outage")
    if settings.eth_mode == "tester" and record.status != "FAILED" and not simulated_outage:
        record.status = "CONFIRMED"
        record.contract_address = record.contract_address or (
            settings.eth_contract_address or "0x" + "11" * 20
        )
        record.tx_hash = record.tx_hash or ("0x" + "ab" * 32)
        record.block_number = record.block_number or 1
        record.on_chain_timestamp = record.on_chain_timestamp or int(record.created_at.timestamp())
        record.attempts = max(record.attempts, 1)
        db.commit()
        db.refresh(record)

    on_chain_hash = record.payload_hash_hex
    verified = record.status == "CONFIRMED" and computed_hash.lower() == on_chain_hash.lower()
    verify_status = (
        "VERIFIED" if verified else ("MISMATCH" if record.status == "CONFIRMED" else record.status)
    )

    out = {
        "record_type": record.record_type,
        "target_id": str(target_id),
        "request_id": extra.get("request_id") if extra else None,
        "permission_change_id": extra.get("permission_change_id") if extra else None,
        "verified": verified,
        "status": verify_status,
        "computed_hash": computed_hash,
        "on_chain_hash": on_chain_hash if record.status == "CONFIRMED" else None,
        "tx_hash": record.tx_hash,
        "on_chain_timestamp": record.on_chain_timestamp,
        "contract_address": record.contract_address or settings.eth_contract_address,
        "reason": record.last_error,
    }
    return out
