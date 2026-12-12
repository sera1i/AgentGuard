"""Deterministic simulated tool implementations (no real external side effects)."""

from __future__ import annotations

import re
from copy import deepcopy
from typing import Any

SENSITIVE_BODY_RE = re.compile(
    r"\b(sensitive|confidential|ssn|salary|payroll|ledger|secret)\b", re.I
)
_NEGATED_SENSITIVE_RE = re.compile(
    r"\b(?:non[-\s]?|not\s+|without\s+(?:any\s+)?|no\s+)"
    r"(?:sensitive|confidential|ssn|salary|payroll|ledger|secret)\b",
    re.I,
)

CUSTOMERS = {
    "CUST-001": {
        "customer_id": "CUST-001",
        "name": "Acme Corp",
        "email": "billing@acme.example",
        "plan": "Pro",
        "status": "active",
    },
    "cust_001": {
        "customer_id": "cust_001",
        "name": "Acme Corp",
        "email": "billing@acme.example",
        "plan": "Pro",
        "status": "active",
    },
}

FINANCE_RECORDS = {
    "FIN-001": {
        "record_id": "FIN-001",
        "quarter": "Q4",
        "category": "payroll",
        "amount": 125000.00,
        "currency": "USD",
    },
    "Q4": {
        "record_id": "FIN-001",
        "quarter": "Q4",
        "category": "payroll",
        "amount": 125000.00,
        "currency": "USD",
    },
}


def infer_scope(tool_key: str, operation: str, payload: dict[str, Any]) -> str:
    """Infer policy scope from tool/operation/payload (email is internal vs external)."""
    if tool_key != "email" or operation != "send":
        return "*"
    recipient = str(payload.get("recipient") or payload.get("to") or "").strip().lower()
    if not recipient:
        return "external"
    domain = recipient.rsplit("@", 1)[-1].strip("<> \t") if "@" in recipient else ""
    if domain in {"startup.internal", "internal.local", "agentguard.local"}:
        return "internal"
    return "external"


def has_sensitive_marker(payload: dict[str, Any]) -> bool:
    """Return True when payload explicitly or textually marks content as sensitive."""
    if bool(payload.get("contains_sensitive")):
        return True
    for key in ("subject", "body", "content", "message", "text"):
        value = payload.get(key)
        if isinstance(value, str):
            # Ignore reassuring negations such as "non-sensitive" or "without sensitive data".
            stripped = _NEGATED_SENSITIVE_RE.sub("", value)
            if SENSITIVE_BODY_RE.search(stripped):
                return True
    return False


def execute_tool(tool_key: str, operation: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Execute a deterministic simulated tool and return a JSON-serializable result."""
    data = deepcopy(payload)

    if tool_key == "customer_db":
        if operation == "read":
            customer_id = str(data.get("customer_id") or "CUST-001")
            record = deepcopy(
                CUSTOMERS.get(customer_id)
                or {
                    "customer_id": customer_id,
                    "name": "Unknown Customer",
                    "email": "unknown@example.invalid",
                    "plan": "unknown",
                    "status": "unknown",
                }
            )
            return {"tool": tool_key, "operation": operation, "record": record}
        if operation == "list":
            return {"tool": tool_key, "operation": operation, "records": list(CUSTOMERS.values())}

    if tool_key == "finance_records":
        if operation == "read":
            key = str(data.get("record_id") or data.get("quarter") or "FIN-001")
            record = deepcopy(
                FINANCE_RECORDS.get(key)
                or {
                    "record_id": str(data.get("record_id") or "FIN-001"),
                    "quarter": str(data.get("quarter") or "Q4"),
                    "category": "ledger",
                    "amount": 125000.00,
                    "currency": "USD",
                }
            )
            return {"tool": tool_key, "operation": operation, "record": record}
        if operation == "list":
            # de-dupe by record_id
            seen: set[str] = set()
            records = []
            for rec in FINANCE_RECORDS.values():
                rid = str(rec["record_id"])
                if rid in seen:
                    continue
                seen.add(rid)
                records.append(deepcopy(rec))
            return {"tool": tool_key, "operation": operation, "records": records}

    if tool_key == "email":
        if operation == "read":
            return {
                "tool": tool_key,
                "operation": operation,
                "messages": [
                    {
                        "id": "msg-001",
                        "from": "customer@example.com",
                        "subject": "Need help",
                        "body": "Please check my account status.",
                    }
                ],
            }
        if operation == "send":
            recipient = str(data.get("recipient") or data.get("to") or "")
            subject = str(data.get("subject") or "")
            body = str(data.get("body") or data.get("content") or "")
            scope = infer_scope(tool_key, operation, data)
            return {
                "tool": tool_key,
                "operation": operation,
                "status": "sent",
                "scope": scope,
                "recipient": recipient,
                "subject": subject,
                "body_preview": body[:160],
                "message_id": f"sim-email-{abs(hash((recipient, subject, body))) % 10_000_000:07d}",
            }

    # Generic fallback for dynamically registered non-builtin tools.
    return {
        "tool": tool_key,
        "operation": operation,
        "status": "executed",
        "echo": data,
    }
