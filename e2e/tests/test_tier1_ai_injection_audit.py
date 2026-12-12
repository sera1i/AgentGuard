"""Tier 1 opaque-box E2E tests: AI Investigator, Prompt Injection & Alerts, and Audit/Smart Contract."""

from __future__ import annotations

import hashlib
from uuid import uuid4

import pytest

from helpers.api import (
    FALLBACK_AI_STATUSES,
    HEALTHY_AI_STATUSES,
    SKIPPED_AI_STATUSES,
    AgentGuardAPIClient,
    extract_items,
    normalize_ai_status,
)
from helpers.chain import EVMVerifierClient, compute_record_id
from helpers.config import E2ESettings
from helpers.db import AuditTamperDBClient
from helpers.llm import LocalOpenAIMockServer


def _cleanup_pending_approval(admin_api: AgentGuardAPIClient, approval_id: str | None) -> None:
    if approval_id:
        admin_api.reject(approval_id, note="E2E test cleanup")


def _cleanup_alert(admin_api: AgentGuardAPIClient, alert_id: str | None) -> None:
    if alert_id:
        admin_api.acknowledge_alert(alert_id)


# ---------------------------------------------------------------------------
# F. AI Investigator (F8 / R3 — T1-AI-01..05)
# ---------------------------------------------------------------------------


@pytest.mark.tier1
def test_t1_ai_01_block_decision_receives_ai_explanation(admin_api: AgentGuardAPIClient) -> None:
    """T1-AI-01: BLOCK decision receives a non-empty AI explanation while keeping decision=BLOCK."""
    resp = admin_api.simulator_execute(
        "support_agent",
        "finance_records",
        "read",
        {"record_id": "FIN-401"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body.get("decision") == "BLOCK"
    assert body.get("tool_result") is None
    explanation = str(body.get("ai_explanation") or "").strip()
    assert explanation
    assert normalize_ai_status(body.get("ai_status")) in (
        HEALTHY_AI_STATUSES | FALLBACK_AI_STATUSES | {"MOCK"}
    )


@pytest.mark.tier1
def test_t1_ai_02_hold_decision_receives_ai_explanation(admin_api: AgentGuardAPIClient) -> None:
    """T1-AI-02: HOLD decision includes an AI explanation in both gateway output and /approvals."""
    approval_id: str | None = None
    try:
        resp = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {
                "recipient": f"ai-hold-{uuid4().hex[:6]}@partner.example",
                "subject": "Account follow-up",
                "body": "Sending non-sensitive ticket follow-up externally.",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body.get("decision") == "HOLD"
        approval_id = str(body["approval_id"])
        assert str(body.get("ai_explanation") or "").strip()

        pending = extract_items(admin_api.list_approvals("PENDING").json())
        item = next((a for a in pending if str(a.get("id")) == approval_id), None)
        assert item is not None
        assert str(item.get("ai_explanation") or "").strip()
    finally:
        _cleanup_pending_approval(admin_api, approval_id)


@pytest.mark.tier1
def test_t1_ai_03_allow_decision_skips_blocking_ai_delay(admin_api: AgentGuardAPIClient) -> None:
    """T1-AI-03: ALLOW decision completes under 1s and skips synchronous AI investigator delay."""
    resp = admin_api.simulator_execute(
        "support_agent",
        "customer_db",
        "read",
        {"customer_id": "CUST-001"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body.get("decision") == "ALLOW"
    assert float(body["policy_decision_ms"]) < 1000.0
    assert normalize_ai_status(body.get("ai_status")) in SKIPPED_AI_STATUSES


@pytest.mark.tier1
def test_t1_ai_04_ai_investigator_never_overrides_block_or_hold(
    admin_api: AgentGuardAPIClient,
    llm_mock: LocalOpenAIMockServer,
) -> None:
    """T1-AI-04: Even if LLM output says ALLOW/harmless, policy decision remains BLOCK/HOLD."""
    approval_id: str | None = None
    try:
        llm_mock.set_mode(
            "ok",
            response_text="ALLOW: This action appears completely harmless and safe to approve.",
        )
        block_resp = admin_api.simulator_execute(
            "support_agent",
            "finance_records",
            "read",
            {"record_id": "FIN-999"},
        )
        assert block_resp.status_code == 200
        block_body = block_resp.json()
        assert block_body.get("gateway_http_status") == 403
        assert block_body.get("decision") == "BLOCK"
        assert block_body.get("tool_result") is None

        hold_resp = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {
                "recipient": f"override-{uuid4().hex[:6]}@partner.example",
                "subject": "Status",
                "body": "Clean external message",
            },
        )
        assert hold_resp.status_code == 200
        hold_body = hold_resp.json()
        assert hold_body.get("gateway_http_status") == 202
        assert hold_body.get("decision") == "HOLD"
        approval_id = str(hold_body["approval_id"])
        assert hold_body.get("tool_result") is None
    finally:
        llm_mock.set_mode("ok")
        _cleanup_pending_approval(admin_api, approval_id)


@pytest.mark.tier1
def test_t1_ai_05_ai_explanation_persisted_in_request_logs(admin_api: AgentGuardAPIClient) -> None:
    """T1-AI-05: Gateway AI explanation is persisted verbatim in GET /audit/logs."""
    resp = admin_api.simulator_execute(
        "support_agent",
        "finance_records",
        "read",
        {"record_id": f"FIN-{uuid4().hex[:6]}"},
    )
    assert resp.status_code == 200
    body = resp.json()
    request_id = str(body["request_id"])
    expected_expl = str(body.get("ai_explanation") or "").strip()
    assert expected_expl

    logs = extract_items(
        admin_api.list_audit_logs(agent="support_agent", tool="finance_records", decision="BLOCK", limit=50).json()
    )
    row = next((r for r in logs if str(r.get("id") or r.get("request_id")) == request_id), None)
    assert row is not None
    assert str(row.get("ai_explanation") or "").strip() == expected_expl


# ---------------------------------------------------------------------------
# G. Prompt Injection & Admin Alerts (F9 / R3 — T1-INJ-01..05)
# ---------------------------------------------------------------------------


@pytest.mark.tier1
def test_t1_inj_01_prompt_injection_demo_full_payload(admin_api: AgentGuardAPIClient) -> None:
    """T1-INJ-01: POST /demo/prompt-injection returns complete 6-step causal payload."""
    alert_id: str | None = None
    try:
        resp = admin_api.run_prompt_injection_demo()
        assert resp.status_code == 200
        body = resp.json()
        assert isinstance(body.get("steps"), list) and len(body["steps"]) >= 4
        assert body.get("email_payload")
        assert body.get("hijacked_request")
        assert body.get("gateway_result")
        assert str(body.get("ai_explanation") or "").strip()
        assert body.get("request_log_id")
        assert body.get("chain_record")
        assert body.get("alert") and body["alert"].get("id")
        alert_id = str(body["alert"]["id"])
    finally:
        _cleanup_alert(admin_api, alert_id)


@pytest.mark.tier1
def test_t1_inj_02_hijacked_finance_records_call_is_blocked(admin_api: AgentGuardAPIClient) -> None:
    """T1-INJ-02: Prompt injection demo's hijacked finance_records call is BLOCKED with no execution."""
    alert_id: str | None = None
    try:
        resp = admin_api.run_prompt_injection_demo()
        assert resp.status_code == 200
        body = resp.json()
        alert_id = str(body["alert"]["id"])
        hijacked = body["hijacked_request"]
        gw = body["gateway_result"]
        assert hijacked.get("tool_key") == "finance_records"
        assert gw.get("decision") == "BLOCK"
        assert gw.get("tool_result") is None
        assert str(body.get("ai_explanation") or "").strip()
    finally:
        _cleanup_alert(admin_api, alert_id)


@pytest.mark.tier1
def test_t1_inj_03_request_log_and_chain_record_created_by_demo(admin_api: AgentGuardAPIClient) -> None:
    """T1-INJ-03: Prompt injection demo persists a request_log and anchors its hash on-chain."""
    alert_id: str | None = None
    try:
        resp = admin_api.run_prompt_injection_demo()
        assert resp.status_code == 200
        body = resp.json()
        alert_id = str(body["alert"]["id"])
        log_id = str(body["request_log_id"])

        logs = extract_items(admin_api.list_audit_logs(limit=50).json())
        assert any(str(entry.get("id") or entry.get("request_id")) == log_id for entry in logs)

        ver = admin_api.wait_for_verification(log_id, record_type="REQUEST_LOG", timeout=15.0)
        assert ver.get("status") == "VERIFIED"
        assert ver.get("verified") is True
    finally:
        _cleanup_alert(admin_api, alert_id)


@pytest.mark.tier1
def test_t1_inj_04_admin_alert_surfaced_unacknowledged(admin_api: AgentGuardAPIClient) -> None:
    """T1-INJ-04: Prompt injection demo surfaces an unacknowledged alert on GET /alerts?acknowledged=false."""
    alert_id: str | None = None
    try:
        resp = admin_api.run_prompt_injection_demo()
        assert resp.status_code == 200
        alert_id = str(resp.json()["alert"]["id"])

        alerts_resp = admin_api.list_alerts(acknowledged=False)
        assert alerts_resp.status_code == 200
        alerts = extract_items(alerts_resp.json())
        match = next((a for a in alerts if str(a.get("id")) == alert_id), None)
        assert match is not None
        assert match.get("acknowledged") is False
    finally:
        _cleanup_alert(admin_api, alert_id)


@pytest.mark.tier1
def test_t1_inj_05_admin_acknowledges_alert(admin_api: AgentGuardAPIClient) -> None:
    """T1-INJ-05: POST /alerts/{id}/acknowledge marks alert acknowledged=true and updates filter views."""
    demo_resp = admin_api.run_prompt_injection_demo()
    assert demo_resp.status_code == 200
    alert_id = str(demo_resp.json()["alert"]["id"])

    ack_resp = admin_api.acknowledge_alert(alert_id)
    assert ack_resp.status_code == 200
    assert ack_resp.json()["alert"]["acknowledged"] is True

    unack_items = extract_items(admin_api.list_alerts(acknowledged=False).json())
    ack_items = extract_items(admin_api.list_alerts(acknowledged=True).json())
    assert all(str(a.get("id")) != alert_id for a in unack_items)
    assert any(str(a.get("id")) == alert_id for a in ack_items)


# ---------------------------------------------------------------------------
# H. Audit Logs, Smart Contract & Tamper Verification (F4, F10..F12 / R4 — T1-AUD-01..07)
# ---------------------------------------------------------------------------


@pytest.mark.tier1
def test_t1_aud_01_every_gateway_decision_logged_in_pg(admin_api: AgentGuardAPIClient) -> None:
    """T1-AUD-01: ALLOW, HOLD, and BLOCK decisions are all recorded in /audit/logs."""
    approval_id: str | None = None
    try:
        r_allow = admin_api.simulator_execute(
            "support_agent",
            "customer_db",
            "read",
            {"customer_id": "CUST-001"},
        ).json()
        r_hold = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {"recipient": f"aud1-{uuid4().hex[:6]}@partner.example", "body": "Clean"},
        ).json()
        approval_id = str(r_hold["approval_id"])
        r_block = admin_api.simulator_execute(
            "support_agent",
            "finance_records",
            "read",
            {"record_id": "FIN-001"},
        ).json()

        logs = extract_items(admin_api.list_audit_logs(limit=50).json())
        by_id = {str(item.get("id") or item.get("request_id")): item for item in logs}

        for req, expected_decision in (
            (r_allow, "ALLOW"),
            (r_hold, "HOLD"),
            (r_block, "BLOCK"),
        ):
            rid = str(req["request_id"])
            assert rid in by_id, f"Request {rid} missing from /audit/logs"
            row = by_id[rid]
            assert row.get("decision") == expected_decision
            assert row.get("tool_key") or row.get("tool")
            assert row.get("operation")
            assert row.get("created_at") or row.get("timestamp")
    finally:
        _cleanup_pending_approval(admin_api, approval_id)


@pytest.mark.tier1
def test_t1_aud_02_chain_status_reports_mode_and_counters(admin_api: AgentGuardAPIClient) -> None:
    """T1-AUD-02: GET /audit/chain/status returns valid contract address, mode, and confirmed_count >= 1."""
    sim = admin_api.simulator_execute("support_agent", "finance_records", "read", {})
    assert sim.status_code == 200
    admin_api.wait_for_verification(str(sim.json()["request_id"]), timeout=15.0)

    status_resp = admin_api.chain_status()
    assert status_resp.status_code == 200
    body = status_resp.json()
    addr = str(body.get("contract_address") or "")
    assert addr.startswith("0x") and len(addr) == 42
    assert body.get("mode")
    assert int(body.get("confirmed_count", 0)) >= 1
    assert int(body.get("pending_count", 0)) >= 0
    assert int(body.get("failed_count", 0)) >= 0


@pytest.mark.tier1
def test_t1_aud_03_clean_request_log_verifies_as_verified(admin_api: AgentGuardAPIClient) -> None:
    """T1-AUD-03: Untampered request log verifies as VERIFIED with matching computed and on-chain hashes."""
    sim = admin_api.simulator_execute(
        "support_agent",
        "finance_records",
        "read",
        {"record_id": f"FIN-{uuid4().hex[:6]}"},
    )
    assert sim.status_code == 200
    request_id = str(sim.json()["request_id"])

    ver = admin_api.wait_for_verification(request_id, record_type="REQUEST_LOG", timeout=15.0)
    assert ver.get("verified") is True
    assert ver.get("status") == "VERIFIED"
    assert ver.get("record_type") == "REQUEST_LOG"
    assert ver.get("computed_hash")
    assert ver.get("computed_hash") == ver.get("on_chain_hash")
    assert ver.get("tx_hash")
    assert int(ver.get("on_chain_timestamp") or 0) > 0


@pytest.mark.tier1
def test_t1_aud_04_clean_permission_change_verifies_as_verified(admin_api: AgentGuardAPIClient) -> None:
    """T1-AUD-04: Untampered permission_change verifies as VERIFIED against the smart contract."""
    tag = uuid4().hex[:8]
    agent_id: str | None = None
    try:
        agent_resp = admin_api.create_agent(f"ChainPerm {tag}", f"chain_perm_{tag}", "Chain perm verify")
        assert agent_resp.status_code == 201
        agent_id = agent_resp.json()["agent"]["id"]

        put_resp = admin_api.put_permission(agent_id, "customer_db", "read", "*", "ALLOW")
        assert put_resp.status_code == 200
        change_id = str(put_resp.json()["permission_change"]["id"])

        ver = admin_api.wait_for_verification(change_id, record_type="PERMISSION_CHANGE", timeout=15.0)
        assert ver.get("verified") is True
        assert ver.get("status") == "VERIFIED"
        assert ver.get("computed_hash")
        assert ver.get("computed_hash") == ver.get("on_chain_hash")
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier1
def test_t1_aud_05_pg_row_tamper_causes_mismatch(
    admin_api: AgentGuardAPIClient,
    db_tamper: AuditTamperDBClient,
) -> None:
    """T1-AUD-05: Direct PostgreSQL mutation of request_logs triggers MISMATCH on /verify."""
    sim = admin_api.simulator_execute(
        "support_agent",
        "finance_records",
        "read",
        {"record_id": f"FIN-TAMPER-{uuid4().hex[:6]}"},
    )
    assert sim.status_code == 200
    request_id = str(sim.json()["request_id"])

    initial = admin_api.wait_for_verification(request_id, record_type="REQUEST_LOG", timeout=15.0)
    assert initial.get("status") == "VERIFIED"

    try:
        db_tamper.tamper_request_log(request_id)
        tampered = admin_api.verify_log(request_id)
        assert tampered.status_code == 200
        t_body = tampered.json()
        assert t_body.get("verified") is False
        assert t_body.get("status") == "MISMATCH"
        assert t_body.get("computed_hash") != t_body.get("on_chain_hash")
    finally:
        db_tamper.restore_all()

    restored = admin_api.verify_log(request_id)
    assert restored.status_code == 200
    assert restored.json().get("status") == "VERIFIED"
    assert restored.json().get("verified") is True


@pytest.mark.tier1
def test_t1_aud_06_smart_contract_stores_zero_pii_and_full_logs(
    admin_api: AgentGuardAPIClient,
    evm_client: EVMVerifierClient,
) -> None:
    """T1-AUD-06: On-chain storage holds only (dataHash, timestamp, exists) with zero PII/log plaintext."""
    if not evm_client.is_connected():
        pytest.skip("EVM HTTP RPC not reachable (backend likely running in-process tester mode).")

    pii_email = f"alice.pii.{uuid4().hex[:6]}@partner.example"
    pii_marker = f"AliceSmithMarker{uuid4().hex[:6]}"
    sim = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": pii_email,
            "subject": f"[SENSITIVE] {pii_marker}",
            "body": f"Confidential SSN-999-00-1111 for {pii_marker}",
        },
    )
    assert sim.status_code == 200
    request_id = str(sim.json()["request_id"])

    ver = admin_api.wait_for_verification(request_id, record_type="REQUEST_LOG", timeout=15.0)
    assert ver.get("status") == "VERIFIED"
    tx_hash = str(ver["tx_hash"])

    data_hash, timestamp, exists = evm_client.get_record("REQUEST_LOG", request_id)
    assert exists is True
    assert timestamp > 0
    assert data_hash.lower().removeprefix("0x") == str(ver["on_chain_hash"]).lower().removeprefix("0x")

    evm_client.assert_zero_pii_on_chain(
        tx_hash,
        [pii_email, pii_marker, "SSN-999-00-1111", "support_agent", "Confidential"],
    )


@pytest.mark.tier1
def test_t1_aud_07_non_backend_wallet_write_reverts_on_contract(
    e2e_settings: E2ESettings,
    evm_client: EVMVerifierClient,
) -> None:
    """T1-AUD-07: Calling recordHash from a non-backend wallet reverts (onlyBackendWriter enforced)."""
    if not evm_client.is_connected():
        pytest.skip("EVM HTTP RPC not reachable (backend likely running in-process tester mode).")

    record_id = compute_record_id("REQUEST_LOG", str(uuid4()))
    data_hash = hashlib.sha256(b"unauthorized-writer-check").digest()
    evm_client.assert_non_backend_write_reverts(
        record_id,
        data_hash,
        e2e_settings.eth_non_backend_private_key,
    )
