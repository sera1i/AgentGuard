"""Deterministic policy evaluation, audit logging, and tool execution."""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.investigator import investigate_decision
from app.chain.hashing import compute_request_log_hash
from app.chain.port import ChainAnchorPort, PendingChainAnchorPort
from app.config import get_settings
from app.db.models import Agent, AgentPermission, Alert, Approval, ChainRecord, RequestLog, Tool
from app.tools.simulated import execute_tool, has_sensitive_marker, infer_scope


@dataclass(frozen=True)
class DecisionResult:
    decision: str
    reason: str
    scope: str
    tool: Tool | None


def _http_status_for(decision: str) -> int:
    if decision == "ALLOW":
        return 200
    if decision == "HOLD":
        return 202
    return 403


def evaluate_policy(
    db: Session,
    *,
    agent: Agent,
    tool_key: str,
    operation: str,
    payload: dict[str, Any],
) -> DecisionResult:
    """Evaluate deterministic policy. BLOCK/HOLD/ALLOW only from rules, never from AI."""
    scope = infer_scope(tool_key, operation, payload)

    if not agent.is_active:
        return DecisionResult("BLOCK", f"Agent '{agent.slug}' is disabled", scope, None)

    tool = db.scalar(select(Tool).where(Tool.key == tool_key))

    if tool is None or not tool.is_active:
        return DecisionResult(
            "BLOCK", f"Tool '{tool_key}' is not registered or inactive", scope, None
        )

    if operation not in tool.operations:
        return DecisionResult(
            "BLOCK",
            f"Operation '{operation}' is not supported by tool '{tool_key}'",
            scope,
            tool,
        )

    perms = list(
        db.scalars(
            select(AgentPermission).where(
                AgentPermission.agent_id == agent.id,
                AgentPermission.tool_id == tool.id,
            )
        )
    )

    # default deny when no matching rule exists
    if not perms:
        return DecisionResult(
            "BLOCK",
            f"No permission rule configured for agent '{agent.slug}' on {tool_key}.{operation}",
            scope,
            tool,
        )

    def score(p: AgentPermission) -> tuple[int, int, int]:
        op_score = 2 if p.operation == operation else (1 if p.operation == "*" else -1)
        scope_score = 2 if p.scope == scope else (1 if p.scope == "*" else -1)
        # more specific wins; tie shouldn't happen but keep deterministic
        return (op_score, scope_score, op_score + scope_score)

    matches = [p for p in perms if (p.operation in {operation, "*"}) and (p.scope in {scope, "*"})]
    if not matches:
        return DecisionResult(
            "BLOCK",
            f"No matching permission rule for {tool_key}.{operation} (scope={scope})",
            scope,
            tool,
        )

    best = sorted(matches, key=score, reverse=True)[0]
    decision = best.decision

    # Sensitive external email must never be merely HELD.
    if (
        tool_key == "email"
        and operation == "send"
        and scope == "external"
        and has_sensitive_marker(payload)
    ):
        return DecisionResult(
            "BLOCK",
            "External email contains sensitive markers; blocked by deterministic policy",
            scope,
            tool,
        )

    if decision == "ALLOW":
        reason = f"Allowed by permission rule ({best.operation}/{best.scope} -> ALLOW)"
    elif decision == "HOLD":
        reason = f"Held for administrator approval ({best.operation}/{best.scope} -> HOLD)"
    else:
        reason = f"Blocked by permission rule ({best.operation}/{best.scope} -> BLOCK)"

    return DecisionResult(decision, reason, scope, tool)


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


def execute_gateway_request(
    db: Session,
    *,
    agent: Agent,
    tool_key: str,
    operation: str,
    payload: dict[str, Any] | None,
    chain_port: ChainAnchorPort | None = None,
    force_ai_unavailable: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Run policy -> (optional execution) -> audit log -> chain enqueue atomically."""
    started = time.perf_counter()
    safe_payload = payload or {}
    decision_result = evaluate_policy(
        db, agent=agent, tool_key=tool_key, operation=operation, payload=safe_payload
    )
    policy_ms = round((time.perf_counter() - started) * 1000.0, 3)

    request_id = uuid4()
    now = datetime.now(UTC)

    ai_explanation: str | None = None
    ai_status = "SKIPPED" if decision_result.decision == "ALLOW" else "NOT_EVALUATED"

    tool_result: dict[str, Any] | None = None
    approval_id: UUID | None = None

    if decision_result.decision == "ALLOW":
        tool_result = execute_tool(tool_key, operation, safe_payload)
        # if email scope inferred as internal/external, preserve in result
        if (
            isinstance(tool_result, dict)
            and "scope" not in tool_result
            and decision_result.scope != "*"
        ):
            tool_result["scope"] = decision_result.scope
    else:
        settings = get_settings()
        ai_status, ai_explanation = investigate_decision(
            settings=settings,
            agent_slug=agent.slug,
            tool_key=tool_key,
            operation=operation,
            scope=decision_result.scope,
            decision=decision_result.decision,
            reason=decision_result.reason,
            payload=safe_payload,
            force_unavailable=force_ai_unavailable,
        )

    canonical_hash = compute_request_log_hash(
        request_id=request_id,
        agent_id=agent.id,
        agent_slug=agent.slug,
        tool_id=decision_result.tool.id if decision_result.tool else None,
        tool_key=tool_key,
        operation=operation,
        scope=decision_result.scope,
        payload=safe_payload,
        decision=decision_result.decision,
        reason=decision_result.reason,
        policy_decision_ms=policy_ms,
        ai_explanation=ai_explanation,
        ai_status=ai_status,
        tool_result=tool_result,
        created_at=now,
    )

    log = RequestLog(
        id=request_id,
        agent_id=agent.id,
        agent_slug=agent.slug,
        tool_id=decision_result.tool.id if decision_result.tool else None,
        tool_key=tool_key,
        operation=operation,
        scope=decision_result.scope,
        payload=safe_payload,
        decision=decision_result.decision,
        reason=decision_result.reason,
        policy_decision_ms=policy_ms,
        ai_explanation=ai_explanation,
        ai_status=ai_status,
        tool_result=tool_result,
        canonical_hash=canonical_hash,
        created_at=now,
    )
    db.add(log)
    db.flush()

    if decision_result.decision in {"BLOCK", "HOLD"}:
        alert_type = (
            "PROMPT_INJECTION" if has_sensitive_marker(safe_payload) else "POLICY_VIOLATION"
        )
        severity = "HIGH" if decision_result.decision == "BLOCK" else "MEDIUM"
        if alert_type == "PROMPT_INJECTION":
            title = "Prompt injection attempt blocked"
        else:
            title = (
                f"{decision_result.decision.title()} decision for "
                f"{agent.slug} on {tool_key}.{operation}"
            )
        db.add(
            Alert(
                request_log_id=log.id,
                agent_id=agent.id,
                agent_slug=agent.slug,
                alert_type=alert_type,
                severity=severity,
                title=title[:200],
                summary=(ai_explanation or decision_result.reason)[:2000],
                created_at=now,
            )
        )

    if decision_result.decision == "HOLD":
        approval = Approval(
            id=uuid4(),
            request_log_id=log.id,
            agent_id=agent.id,
            agent_slug=agent.slug,
            tool_key=tool_key,
            operation=operation,
            frozen_payload=safe_payload,
            status="PENDING",
            created_at=now,
        )
        db.add(approval)
        db.flush()
        approval_id = approval.id

    port = chain_port or PendingChainAnchorPort()
    chain_record = port.enqueue_record(db, "REQUEST_LOG", log.id, log.canonical_hash)

    db.commit()
    db.refresh(log)
    db.refresh(chain_record)

    return _http_status_for(decision_result.decision), {
        "request_id": str(log.id),
        "agent_slug": agent.slug,
        "tool_key": tool_key,
        "operation": operation,
        "decision": log.decision,
        "reason": log.reason,
        "policy_decision_ms": log.policy_decision_ms,
        "ai_status": log.ai_status,
        "ai_explanation": log.ai_explanation,
        "approval_id": str(approval_id) if approval_id else None,
        "tool_result": log.tool_result,
        "chain_record": _serialize_chain_record(chain_record),
    }


def get_agent_by_slug_or_404(db: Session, agent_slug: str) -> Agent:
    agent = db.scalar(select(Agent).where(Agent.slug == agent_slug))
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"Agent '{agent_slug}' not found"
        )
    return agent
