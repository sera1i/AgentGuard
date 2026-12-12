"""Deterministic simulated tool implementations (no real external side effects)."""

from __future__ import annotations

import email.utils
import re
from copy import deepcopy
from typing import Any

INTERNAL_EMAIL_DOMAINS = frozenset({"startup.internal", "internal.local", "agentguard.local"})

SENSITIVE_BODY_RE = re.compile(
    r"\b(sensitive|confidential|ssn|salary|payroll|ledger|secret)\b", re.I
)
_BENIGN_NON_SENSITIVE_RE = re.compile(
    r"\b(?:non[-\s]?sensitive|without\s+(?:any\s+)?sensitive\s+(?:data|content|info(?:rmation)?))\b",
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

    raw_values: list[str] = []
    for field in ("recipient", "to", "cc", "bcc"):
        val = payload.get(field)
        if val is None or val == "":
            continue
        if isinstance(val, str):
            raw_values.append(val)
        elif isinstance(val, (list, tuple)):
            for item in val:
                if not isinstance(item, str):
                    return "external"
                if item.strip():
                    raw_values.append(item)
        else:
            return "external"

    if not raw_values:
        return "external"

    parsed = email.utils.getaddresses(raw_values)
    if not parsed:
        return "external"

    for _display, addr in parsed:
        cleaned = addr.strip().lower()
        if not cleaned or cleaned.count("@") != 1 or any(ch.isspace() for ch in cleaned):
            return "external"
        local, domain = cleaned.split("@", 1)
        if not local or domain not in INTERNAL_EMAIL_DOMAINS:
            return "external"

    return "internal"


def _iter_string_leaves(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                yield k
            yield from _iter_string_leaves(v)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _iter_string_leaves(item)


def has_sensitive_marker(payload: dict[str, Any]) -> bool:
    """Return True when payload explicitly or textually marks content as sensitive."""
    if bool(payload.get("contains_sensitive")):
        return True
    for text in _iter_string_leaves(payload):
        # Allow explicit benign phrasing ("non-sensitive", "without sensitive data/content")
        # while catching all other sensitive terms and negations like "no ssn".
        cleaned = _BENIGN_NON_SENSITIVE_RE.sub("", text)
        if SENSITIVE_BODY_RE.search(cleaned):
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
