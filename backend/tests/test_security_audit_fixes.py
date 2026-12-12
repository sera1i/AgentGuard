"""Regression tests for security audit fixes."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.investigator import investigate_decision
from app.audit.service import verify_record
from app.config import Settings
from app.db.models import Agent, ChainRecord
from app.gateway.service import evaluate_policy
from app.tools.simulated import has_sensitive_marker, infer_scope


def test_infer_scope_blocks_email_rsplit_and_multi_recipient_bypasses() -> None:
    """Any external, multi-recipient, or malformed address must resolve to external."""
    assert infer_scope("email", "send", {"recipient": "alice@startup.internal"}) == "internal"
    assert infer_scope("email", "send", {"to": "bob@agentguard.local"}) == "internal"

    bypasses = [
        {"recipient": "attacker@evil.com, a@startup.internal"},
        {"recipient": '"a@startup.internal" <attacker@evil.com>'},
        {"recipient": "alice@startup.internal", "cc": "leak@evil.com"},
        {"recipient": "alice@startup.internal", "bcc": ["leak@evil.com"]},
        {"to": ["alice@startup.internal", "leak@evil.com"]},
        {"recipient": "attacker@evil.com <@startup.internal>"},
        {"recipient": ""},
    ]
    for payload in bypasses:
        assert infer_scope("email", "send", payload) == "external", payload


def test_has_sensitive_marker_recursive_and_no_negation_bypass() -> None:
    """Recursive scanning catches nested/negated bypasses while preserving benign phrasing."""
    assert has_sensitive_marker({"body": "no ssn 123-45-6789"}) is True
    assert has_sensitive_marker({"body": "not confidential"}) is True
    assert has_sensitive_marker({"body": "without secret key"}) is True
    assert has_sensitive_marker({"body": ["payroll", "q4"]}) is True
    assert has_sensitive_marker({"extra_note": {"nested": "salary data"}}) is True

    assert has_sensitive_marker({"body": "Sending non-sensitive ticket follow-up."}) is False
    assert has_sensitive_marker({"body": "Routine update without sensitive data."}) is False
    assert has_sensitive_marker({"body": "Routine update without sensitive content."}) is False


def test_evaluate_policy_blocks_disabled_agent_and_literal_wildcard_operation(
    db_session: Session,
) -> None:
    """evaluate_policy must block disabled agents and literal operation='*'."""
    agent = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    assert agent is not None

    wildcard_res = evaluate_policy(
        db_session,
        agent=agent,
        tool_key="customer_db",
        operation="*",
        payload={},
    )
    assert wildcard_res.decision == "BLOCK"
    assert "not supported" in wildcard_res.reason

    agent.is_active = False
    db_session.commit()
    try:
        disabled_res = evaluate_policy(
            db_session,
            agent=agent,
            tool_key="customer_db",
            operation="read",
            payload={"customer_id": "CUST-001"},
        )
        assert disabled_res.decision == "BLOCK"
        assert "disabled" in disabled_res.reason.lower()
    finally:
        agent.is_active = True
        db_session.commit()


def test_approval_rejects_disabled_agent_and_preserves_confirmed_chain_hash(
    client: TestClient, db_session: Session, admin_headers: dict[str, str]
) -> None:
    """Approving a HOLD fails 409 if agent is disabled, and keeps CONFIRMED hash."""
    # Create a HOLD request via simulator
    sim = client.post(
        "/api/v1/simulator/execute",
        headers=admin_headers,
        json={
            "agent_slug": "support_agent",
            "tool_key": "email",
            "operation": "send",
            "payload": {
                "recipient": "partner@example.com",
                "subject": "Status",
                "body": "Routine update without sensitive data.",
            },
        },
    )
    assert sim.status_code in (200, 202)
    assert sim.json()["decision"] == "HOLD"
    approval_id = sim.json()["approval_id"]
    request_id = sim.json()["request_id"]

    agent = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    assert agent is not None
    agent.is_active = False
    db_session.commit()

    blocked_approve = client.post(
        f"/api/v1/approvals/{approval_id}/approve",
        headers=admin_headers,
        json={"note": "should fail"},
    )
    assert blocked_approve.status_code == 409

    # Re-enable agent and mark ChainRecord CONFIRMED before approving
    agent.is_active = True
    chain_rec = db_session.scalar(
        select(ChainRecord).where(
            ChainRecord.record_type == "REQUEST_LOG",
            ChainRecord.target_id == request_id,
        )
    )
    assert chain_rec is not None
    original_hash = chain_rec.payload_hash_hex
    chain_rec.status = "CONFIRMED"
    db_session.commit()

    ok_approve = client.post(
        f"/api/v1/approvals/{approval_id}/approve",
        headers=admin_headers,
        json={"note": "approved after confirm"},
    )
    assert ok_approve.status_code == 200
    assert ok_approve.json()["chain_record"]["payload_hash_hex"] == original_hash


def test_verify_is_read_only_in_tester_mode_and_uses_onchain_get_record_in_rpc_mode(
    client: TestClient,
    db_session: Session,
    viewer_headers: dict[str, str],
    admin_headers: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GET /verify must not mutate DB in tester mode and must query get_record in rpc mode."""
    sim = client.post(
        "/api/v1/simulator/execute",
        headers=admin_headers,
        json={
            "agent_slug": "support_agent",
            "tool_key": "customer_db",
            "operation": "read",
            "payload": {"customer_id": "CUST-001"},
        },
    )
    assert sim.status_code == 200
    request_id = sim.json()["request_id"]

    resp = client.get(f"/api/v1/audit/logs/{request_id}/verify", headers=viewer_headers)
    assert resp.status_code == 200
    assert resp.json()["status"] == "VERIFIED"

    db_session.expire_all()
    chain_rec = db_session.scalar(
        select(ChainRecord).where(
            ChainRecord.record_type == "REQUEST_LOG",
            ChainRecord.target_id == request_id,
        )
    )
    assert chain_rec is not None
    # Remains PENDING in DB because GET /verify is read-only
    assert chain_rec.status == "PENDING"

    # Now test rpc mode verification via mocked EVMAnchorClient.get_record
    class FakeEVMClient:
        def __init__(self, _settings: Settings) -> None:
            pass

        def get_record(self, _record_id_hex: str) -> tuple[str, int, bool]:
            # Return a different hash on-chain to simulate DB tampering.
            return ("0x" + "ff" * 32, 1700000000, True)

    rpc_settings = Settings(
        _env_file=None,
        database_url="postgresql+psycopg://u:p@127.0.0.1:5432/db",
        jwt_secret="a-test-secret-of-at-least-16-chars",
        eth_mode="rpc",
        eth_rpc_url="http://127.0.0.1:8545",
        eth_contract_address="0x" + "22" * 20,
        eth_backend_private_key=SecretStr("0x" + "33" * 32),
    )
    monkeypatch.setattr("app.audit.service.get_settings", lambda: rpc_settings)
    monkeypatch.setattr("app.audit.service.EVMAnchorClient", FakeEVMClient)

    rpc_verify = verify_record(db_session, record_type="REQUEST_LOG", target_id=chain_rec.target_id)
    assert rpc_verify["verified"] is False
    assert rpc_verify["status"] == "MISMATCH"
    assert rpc_verify["on_chain_hash"] == "0x" + "ff" * 32


def test_ai_investigator_redacts_payload_and_withholds_sensitive_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """External LLM calls must never receive raw payload values or sensitive-marked requests."""
    captured: list[dict] = []

    class FakeResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {"choices": [{"message": {"content": "Blocked by policy."}}]}

    class FakeClient:
        def __init__(self, **_kwargs) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args) -> None:
            return None

        def post(self, _url: str, json: dict, headers: dict):
            captured.append(json)
            return FakeResponse()

    monkeypatch.setattr(httpx, "Client", FakeClient)

    cfg = Settings(
        _env_file=None,
        database_url="postgresql+psycopg://u:p@127.0.0.1:5432/db",
        jwt_secret="a-test-secret-of-at-least-16-chars",
        llm_mode="openai_compatible",
        llm_base_url="https://llm.example.invalid/v1",
        llm_api_key=SecretStr("sk-test-1234567890"),
    )

    # Sensitive payload must not hit external LLM at all
    status_s, _ = investigate_decision(
        settings=cfg,
        agent_slug="support_agent",
        tool_key="email",
        operation="send",
        scope="external",
        decision="BLOCK",
        reason="Sensitive",
        payload={"recipient": "x@evil.com", "body": "ssn 123-45-6789"},
    )
    assert status_s == "COMPLETED"
    assert len(captured) == 0

    # Non-sensitive HOLD hits LLM with schema-only delimited metadata (no raw values)
    status_h, _ = investigate_decision(
        settings=cfg,
        agent_slug="support_agent",
        tool_key="email",
        operation="send",
        scope="external",
        decision="HOLD",
        reason="External hold",
        payload={"recipient": "partner@example.com", "body": "SECRET_RAW_VALUE_CHECK"},
    )
    assert status_h == "COMPLETED"
    assert len(captured) == 1
    sent_text = captured[0]["messages"][1]["content"]
    assert "SECRET_RAW_VALUE_CHECK" not in sent_text
    assert "<untrusted_payload_schema>" in sent_text


def test_cors_rejects_wildcard_and_responses_emit_csp(client: TestClient) -> None:
    """CORS_ORIGINS rejects '*'/'null' and HTTP responses include Content-Security-Policy."""
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            database_url="postgresql+psycopg://u:p@127.0.0.1:5432/db",
            jwt_secret="a-test-secret-of-at-least-16-chars",
            cors_origins="*",
        )
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            database_url="postgresql+psycopg://u:p@127.0.0.1:5432/db",
            jwt_secret="a-test-secret-of-at-least-16-chars",
            cors_origins="null",
        )

    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert "Content-Security-Policy" in resp.headers
