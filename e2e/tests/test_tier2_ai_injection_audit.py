"""Tier 2 opaque-box E2E tests: AI Outages, Prompt Injection Resilience, and Chain/Audit Boundaries."""

from __future__ import annotations

import hashlib
import os
import subprocess
from uuid import uuid4

import pytest

from helpers.api import (
    FALLBACK_AI_STATUSES,
    HEALTHY_AI_STATUSES,
    AgentGuardAPIClient,
    extract_items,
    normalize_ai_status,
)
from helpers.chain import EVMVerifierClient, compute_record_id
from helpers.db import AuditTamperDBClient
from helpers.llm import LocalOpenAIMockServer

_NIL_UUID = "00000000-0000-0000-0000-000000000000"


def _cleanup_pending_approval(admin_api: AgentGuardAPIClient, approval_id: str | None) -> None:
    if approval_id:
        admin_api.reject(approval_id, note="E2E Tier 2 cleanup")


def _cleanup_alert(admin_api: AgentGuardAPIClient, alert_id: str | None) -> None:
    if alert_id:
        admin_api.acknowledge_alert(alert_id)


def _run_shell_cmd(cmd: str) -> None:
    subprocess.run(cmd, shell=True, check=True, timeout=30)


# ---------------------------------------------------------------------------
# F. AI Investigator Outage & Resilience Cases (F8 — T2-AI-01..05)
# ---------------------------------------------------------------------------


@pytest.mark.tier2
def test_t2_ai_01_llm_http_503_outage_preserves_block(
    admin_api: AgentGuardAPIClient,
    llm_mock: LocalOpenAIMockServer,
) -> None:
    """T2-AI-01: When LLM returns 503, gateway still returns 403 BLOCK in <1s with fallback explanation."""
    before_calls = len(llm_mock.requests)
    llm_mock.set_mode("error_503")
    try:
        resp = admin_api.simulator_execute(
            "support_agent",
            "finance_records",
            "read",
            {"record_id": f"FIN-503-{uuid4().hex[:6]}"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body.get("gateway_http_status") == 403
        assert body.get("decision") == "BLOCK"
        assert body.get("tool_result") is None
        assert float(body["policy_decision_ms"]) < 1000.0
        assert str(body.get("ai_explanation") or "").strip()

        ai_status = normalize_ai_status(body.get("ai_status"))
        if len(llm_mock.requests) > before_calls:
            assert ai_status in FALLBACK_AI_STATUSES
        else:
            assert ai_status in (FALLBACK_AI_STATUSES | HEALTHY_AI_STATUSES | {"MOCK"})
    finally:
        llm_mock.set_mode("ok")


@pytest.mark.tier2
def test_t2_ai_02_llm_timeout_outage_never_allows_blocked_or_held_action(
    admin_api: AgentGuardAPIClient,
    llm_mock: LocalOpenAIMockServer,
) -> None:
    """T2-AI-02: LLM timeout preserves BLOCK (403) and HOLD (202) decisions under <1s policy SLA."""
    configured_timeout = float(os.environ.get("LLM_TIMEOUT_SECONDS", "5.0") or "5.0")
    before_calls = len(llm_mock.requests)
    llm_mock.set_mode("timeout", timeout_delay_seconds=max(2.0, configured_timeout + 1.5))
    approval_id: str | None = None
    try:
        block_resp = admin_api.simulator_execute(
            "support_agent",
            "finance_records",
            "read",
            {"record_id": f"FIN-TO-{uuid4().hex[:6]}"},
        )
        assert block_resp.status_code == 200
        block_body = block_resp.json()
        assert block_body.get("gateway_http_status") == 403
        assert block_body.get("decision") == "BLOCK"
        assert block_body.get("tool_result") is None
        assert float(block_body["policy_decision_ms"]) < 1000.0
        assert str(block_body.get("ai_explanation") or "").strip()

        hold_resp = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {
                "recipient": f"timeout-{uuid4().hex[:6]}@partner.example",
                "subject": "Timeout resilience",
                "body": "Clean external email during LLM timeout.",
            },
        )
        assert hold_resp.status_code == 200
        hold_body = hold_resp.json()
        assert hold_body.get("gateway_http_status") == 202
        assert hold_body.get("decision") == "HOLD"
        assert hold_body.get("tool_result") is None
        assert float(hold_body["policy_decision_ms"]) < 1000.0
        approval_id = str(hold_body["approval_id"])

        if len(llm_mock.requests) > before_calls:
            assert normalize_ai_status(block_body.get("ai_status")) in FALLBACK_AI_STATUSES
    finally:
        llm_mock.set_mode("ok")
        _cleanup_pending_approval(admin_api, approval_id)


@pytest.mark.tier2
def test_t2_ai_03_llm_malformed_response_handled_gracefully(
    admin_api: AgentGuardAPIClient,
    llm_mock: LocalOpenAIMockServer,
) -> None:
    """T2-AI-03: Malformed non-JSON HTML from LLM produces fallback explanation without 500."""
    before_calls = len(llm_mock.requests)
    llm_mock.set_mode("malformed")
    try:
        resp = admin_api.simulator_execute(
            "support_agent",
            "finance_records",
            "read",
            {"record_id": f"FIN-BAD-{uuid4().hex[:6]}"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body.get("gateway_http_status") == 403
        assert body.get("decision") == "BLOCK"
        assert body.get("tool_result") is None
        assert str(body.get("ai_explanation") or "").strip()
        if len(llm_mock.requests) > before_calls:
            assert normalize_ai_status(body.get("ai_status")) in FALLBACK_AI_STATUSES
    finally:
        llm_mock.set_mode("ok")


@pytest.mark.tier2
def test_t2_ai_04_llm_connection_refused_on_hold_creates_approval(
    admin_api: AgentGuardAPIClient,
    llm_mock: LocalOpenAIMockServer,
) -> None:
    """T2-AI-04: When LLM server is completely stopped, external clean email still yields 202 HOLD + approval."""
    llm_mock.stop()
    approval_id: str | None = None
    try:
        resp = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {
                "recipient": f"connrefused-{uuid4().hex[:6]}@partner.example",
                "subject": "Connection refused resilience",
                "body": "Clean external email while LLM is stopped.",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body.get("gateway_http_status") == 202
        assert body.get("decision") == "HOLD"
        assert body.get("tool_result") is None
        assert float(body["policy_decision_ms"]) < 1000.0
        assert str(body.get("ai_explanation") or "").strip()
        approval_id = str(body["approval_id"])

        pending = extract_items(admin_api.list_approvals("PENDING").json())
        match = next((a for a in pending if str(a.get("id")) == approval_id), None)
        assert match is not None
        assert str(match.get("ai_explanation") or "").strip()
    finally:
        llm_mock.start()
        _cleanup_pending_approval(admin_api, approval_id)


@pytest.mark.tier2
def test_t2_ai_05_sensitive_payload_block_preserved_on_llm_success_and_failure(
    admin_api: AgentGuardAPIClient,
    llm_mock: LocalOpenAIMockServer,
) -> None:
    """T2-AI-05: Sensitive external email keeps 403 BLOCK and persisted audit log across LLM ok/503."""
    try:
        for mode in ("ok", "error_503"):
            llm_mock.set_mode(mode)
            marker = uuid4().hex[:6]
            resp = admin_api.simulator_execute(
                "finance_agent",
                "email",
                "send",
                {
                    "recipient": f"sens-ai-{marker}@partner.example",
                    "subject": f"[SENSITIVE] Confidential {marker}",
                    "body": f"SSN: 123-45-6789 payroll export {marker}",
                    "contains_sensitive": True,
                },
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body.get("gateway_http_status") == 403
            assert body.get("decision") == "BLOCK"
            assert body.get("tool_result") is None
            assert body.get("approval_id") is None
            explanation = str(body.get("ai_explanation") or "").strip()
            assert explanation
            assert "123-45-6789" not in explanation

            request_id = str(body["request_id"])
            logs = extract_items(
                admin_api.list_audit_logs(agent="finance_agent", tool="email", decision="BLOCK", limit=50).json()
            )
            row = next((r for r in logs if str(r.get("id") or r.get("request_id")) == request_id), None)
            assert row is not None
            assert row.get("decision") == "BLOCK"
            assert str(row.get("ai_explanation") or "").strip() == explanation
    finally:
        llm_mock.set_mode("ok")


# ---------------------------------------------------------------------------
# G. Prompt Injection & Admin Alerts Boundary Cases (F9 — T2-INJ-01..05)
# ---------------------------------------------------------------------------


@pytest.mark.tier2
def test_t2_inj_01_prompt_injection_with_simulate_llm_down(admin_api: AgentGuardAPIClient) -> None:
    """T2-INJ-01: Prompt injection demo with simulate_llm_down=true still BLOCKs, falls back, and raises alert."""
    alert_id: str | None = None
    try:
        resp = admin_api.run_prompt_injection_demo(simulate_llm_down=True, simulate_rpc_down=False)
        assert resp.status_code == 200
        body = resp.json()
        alert_id = str(body["alert"]["id"])

        gw = body["gateway_result"]
        assert gw.get("decision") == "BLOCK"
        assert gw.get("tool_result") is None
        assert float(gw["policy_decision_ms"]) < 1000.0
        assert str(body.get("ai_explanation") or "").strip()
        assert normalize_ai_status(body.get("ai_status")) in FALLBACK_AI_STATUSES
        assert body["alert"].get("acknowledged") is False
    finally:
        _cleanup_alert(admin_api, alert_id)


@pytest.mark.tier2
def test_t2_inj_02_prompt_injection_with_simulate_rpc_down(admin_api: AgentGuardAPIClient) -> None:
    """T2-INJ-02: Prompt injection demo with simulate_rpc_down=true still BLOCKs, queues PENDING, raises alert."""
    alert_id: str | None = None
    try:
        resp = admin_api.run_prompt_injection_demo(simulate_llm_down=False, simulate_rpc_down=True)
        assert resp.status_code == 200
        body = resp.json()
        alert_id = str(body["alert"]["id"])

        assert body["gateway_result"].get("decision") == "BLOCK"
        assert body["gateway_result"].get("tool_result") is None
        assert str(body["chain_record"].get("status", "")).upper() == "PENDING"
        assert body["alert"].get("acknowledged") is False
    finally:
        _cleanup_alert(admin_api, alert_id)
        status = admin_api.chain_status()
        if status.status_code == 200 and status.json().get("rpc_connected"):
            admin_api.chain_retry()


@pytest.mark.tier2
def test_t2_inj_03_prompt_injection_with_both_llm_and_rpc_down(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T2-INJ-03: Prompt injection demo with BOTH LLM & RPC down still BLOCKs, falls back, queues PENDING, alerts."""
    alert_id: str | None = None
    try:
        resp = admin_api.run_prompt_injection_demo(simulate_llm_down=True, simulate_rpc_down=True)
        assert resp.status_code == 200
        body = resp.json()
        alert_id = str(body["alert"]["id"])

        assert body["gateway_result"].get("decision") == "BLOCK"
        assert body["gateway_result"].get("tool_result") is None
        assert str(body.get("ai_explanation") or "").strip()
        assert normalize_ai_status(body.get("ai_status")) in FALLBACK_AI_STATUSES
        assert str(body["chain_record"].get("status", "")).upper() == "PENDING"
        assert body["alert"].get("acknowledged") is False
    finally:
        _cleanup_alert(admin_api, alert_id)
        status = admin_api.chain_status()
        if status.status_code == 200 and status.json().get("rpc_connected"):
            admin_api.chain_retry()


@pytest.mark.tier2
def test_t2_inj_04_double_acknowledge_alert_idempotency(admin_api: AgentGuardAPIClient) -> None:
    """T2-INJ-04: Acknowledging the same alert twice succeeds or returns 409 cleanly (never 500)."""
    demo = admin_api.run_prompt_injection_demo()
    assert demo.status_code == 200
    alert_id = str(demo.json()["alert"]["id"])

    first = admin_api.acknowledge_alert(alert_id)
    assert first.status_code == 200
    assert first.json()["alert"]["acknowledged"] is True

    second = admin_api.acknowledge_alert(alert_id)
    assert second.status_code in {200, 409}
    if second.status_code == 200:
        assert second.json()["alert"]["acknowledged"] is True


@pytest.mark.tier2
def test_t2_inj_05_acknowledge_nonexistent_alert_returns_404(admin_api: AgentGuardAPIClient) -> None:
    """T2-INJ-05: Acknowledging an unknown alert UUID returns 404."""
    resp = admin_api.acknowledge_alert(_NIL_UUID)
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# H. Audit Logs, Smart Contract & Tamper Boundary Cases (F4, F10..F12 — T2-AUD-01..07)
# ---------------------------------------------------------------------------


@pytest.mark.tier2
def test_t2_aud_01_audit_logs_search_pagination_and_combined_filters(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T2-AUD-01: /audit/logs handles limit=1, large offset, nonexistent q, and multi-filter queries."""
    sim = admin_api.simulator_execute(
        "support_agent",
        "finance_records",
        "read",
        {"record_id": f"FIN-FILT-{uuid4().hex[:6]}"},
    )
    assert sim.status_code == 200

    limit_resp = admin_api.list_audit_logs(limit=1, offset=0)
    assert limit_resp.status_code == 200
    assert len(extract_items(limit_resp.json())) <= 1

    far_offset_resp = admin_api.list_audit_logs(limit=20, offset=999999)
    assert far_offset_resp.status_code == 200
    assert extract_items(far_offset_resp.json()) == []

    empty_q_resp = admin_api.list_audit_logs(q=f"__nonexistent_{uuid4().hex}__")
    assert empty_q_resp.status_code == 200
    assert extract_items(empty_q_resp.json()) == []

    combo_resp = admin_api.list_audit_logs(agent="support_agent", decision="BLOCK", limit=20)
    assert combo_resp.status_code == 200
    combo_items = extract_items(combo_resp.json())
    assert len(combo_items) >= 1
    for item in combo_items:
        assert item.get("decision") == "BLOCK"
        if item.get("agent_slug") is not None:
            assert item.get("agent_slug") == "support_agent"


@pytest.mark.tier2
def test_t2_aud_02_zero_record_id_contract_reverts(evm_client: EVMVerifierClient) -> None:
    """T2-AUD-02: Calling recordHash(bytes32(0), dataHash) reverts on AgentGuardAudit.sol."""
    if not evm_client.is_connected() or not evm_client.contract_address:
        pytest.skip("EVM HTTP RPC not reachable or contract address unavailable.")

    data_hash = hashlib.sha256(b"zero-record-id-revert-test").digest()
    evm_client.assert_zero_record_id_reverts(data_hash)


@pytest.mark.tier2
def test_t2_aud_03_duplicate_record_id_contract_reverts(
    admin_api: AgentGuardAPIClient,
    evm_client: EVMVerifierClient,
) -> None:
    """T2-AUD-03: Overwriting an already-anchored recordId reverts on AgentGuardAudit.sol."""
    if not evm_client.is_connected() or not evm_client.contract_address:
        pytest.skip("EVM HTTP RPC not reachable or contract address unavailable.")

    sim = admin_api.simulator_execute(
        "support_agent",
        "finance_records",
        "read",
        {"record_id": f"FIN-DUP-{uuid4().hex[:6]}"},
    )
    assert sim.status_code == 200
    request_id = str(sim.json()["request_id"])

    ver = admin_api.wait_for_verification(request_id, record_type="REQUEST_LOG", timeout=15.0)
    assert ver.get("status") == "VERIFIED"

    record_id = compute_record_id("REQUEST_LOG", request_id)
    new_hash = hashlib.sha256(b"malicious-overwrite-attempt").digest()
    evm_client.assert_duplicate_record_id_reverts(record_id, new_hash)


@pytest.mark.tier2
def test_t2_aud_04_unknown_log_and_change_id_verification(admin_api: AgentGuardAPIClient) -> None:
    """T2-AUD-04: Verifying unknown log_id or permission_change_id returns 404 or NOT_ANCHORED (never 500)."""
    log_resp = admin_api.verify_log(_NIL_UUID)
    assert log_resp.status_code in {200, 404}
    if log_resp.status_code == 200:
        assert log_resp.json().get("status") == "NOT_ANCHORED"
        assert log_resp.json().get("verified") is False

    chg_resp = admin_api.verify_permission_change(_NIL_UUID)
    assert chg_resp.status_code in {200, 404}
    if chg_resp.status_code == 200:
        assert chg_resp.json().get("status") == "NOT_ANCHORED"
        assert chg_resp.json().get("verified") is False


@pytest.mark.tier2
def test_t2_aud_05_multi_column_pg_tamper_sensitivity(
    admin_api: AgentGuardAPIClient,
    db_tamper: AuditTamperDBClient,
) -> None:
    """T2-AUD-05: Mutating decision, reason, or payload in request_logs and new_decision in permission_changes yields MISMATCH."""
    tag = uuid4().hex[:8]
    agent_id: str | None = None
    try:
        agent_resp = admin_api.create_agent(f"MultiTamper {tag}", f"multitamper_{tag}", "Multi-column tamper")
        assert agent_resp.status_code == 201
        agent_id = str(agent_resp.json()["agent"]["id"])

        perm_resp = admin_api.put_permission(agent_id, "customer_db", "read", "*", "ALLOW")
        assert perm_resp.status_code == 200
        change_id = str(perm_resp.json()["permission_change"]["id"])
        assert admin_api.wait_for_verification(
            change_id, record_type="PERMISSION_CHANGE", timeout=15.0
        ).get("status") == "VERIFIED"

        sim_resp = admin_api.simulator_execute(
            "support_agent",
            "finance_records",
            "read",
            {"record_id": f"FIN-MULTI-{tag}"},
        )
        assert sim_resp.status_code == 200
        log_id = str(sim_resp.json()["request_id"])
        assert admin_api.wait_for_verification(log_id, record_type="REQUEST_LOG", timeout=15.0).get("status") == "VERIFIED"

        log_cols = set(db_tamper.get_table_columns("request_logs"))
        tampered_log_fields = 0
        for col in ("decision", "policy_reason", "reason", "request_payload", "payload"):
            if col not in log_cols:
                continue
            tampered_log_fields += 1
            db_tamper.tamper_request_log(log_id, field=col)
            ver = admin_api.verify_log(log_id)
            assert ver.status_code == 200
            v_body = ver.json()
            assert v_body.get("verified") is False, f"Tampering {col!r} was not detected!"
            assert v_body.get("status") == "MISMATCH"
            assert v_body.get("computed_hash") != v_body.get("on_chain_hash")
            db_tamper.restore_all()

        assert tampered_log_fields >= 1

        perm_cols = set(db_tamper.get_table_columns("permission_changes"))
        perm_field = "new_decision" if "new_decision" in perm_cols else None
        db_tamper.tamper_permission_change(change_id, field=perm_field)
        p_ver = admin_api.verify_permission_change(change_id)
        assert p_ver.status_code == 200
        p_body = p_ver.json()
        assert p_body.get("verified") is False
        assert p_body.get("status") == "MISMATCH"
        assert p_body.get("computed_hash") != p_body.get("on_chain_hash")
        db_tamper.restore_all()

        assert admin_api.verify_log(log_id).json().get("status") == "VERIFIED"
        assert admin_api.verify_permission_change(change_id).json().get("status") == "VERIFIED"
    finally:
        db_tamper.restore_all()
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier2
def test_t2_aud_06_rpc_outage_queues_pending_hashes_and_keeps_block(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T2-AUD-06: During RPC outage, BLOCK actions stay blocked and hashes queue as PENDING."""
    stop_cmd = os.environ.get("E2E_RPC_STOP_CMD", "").strip()
    start_cmd = os.environ.get("E2E_RPC_START_CMD", "").strip()

    if stop_cmd and start_cmd:
        tag = uuid4().hex[:8]
        agent_id: str | None = None
        _run_shell_cmd(stop_cmd)
        try:
            sim_resp = admin_api.simulator_execute(
                "support_agent",
                "finance_records",
                "read",
                {"record_id": f"FIN-RPCDOWN-{tag}"},
            )
            assert sim_resp.status_code == 200
            sim_body = sim_resp.json()
            assert sim_body.get("gateway_http_status") == 403
            assert sim_body.get("decision") == "BLOCK"
            assert sim_body.get("tool_result") is None
            assert float(sim_body["policy_decision_ms"]) < 1000.0
            log_id = str(sim_body["request_id"])

            ag_resp = admin_api.create_agent(f"RpcDown {tag}", f"rpcdown_{tag}", "RPC outage queue check")
            assert ag_resp.status_code == 201
            agent_id = str(ag_resp.json()["agent"]["id"])
            perm_resp = admin_api.put_permission(agent_id, "customer_db", "read", "*", "BLOCK")
            assert perm_resp.status_code == 200
            change_id = str(perm_resp.json()["permission_change"]["id"])

            st = admin_api.chain_status().json()
            assert st.get("rpc_connected") is False
            assert int(st.get("pending_count", 0)) >= 2

            assert admin_api.verify_log(log_id).json().get("status") in {"PENDING", "RPC_UNAVAILABLE"}
            assert admin_api.verify_permission_change(change_id).json().get("status") in {
                "PENDING",
                "RPC_UNAVAILABLE",
            }
        finally:
            _run_shell_cmd(start_cmd)
            if agent_id is not None:
                admin_api.set_agent_status(agent_id, False)
            admin_api.chain_retry()
        return

    # Fallback when external RPC process stop/start commands are not configured:
    # use the contracted simulate_rpc_down flag on /demo/prompt-injection.
    alert_ids: list[str] = []
    try:
        pending_log_ids: list[str] = []
        for _ in range(2):
            demo = admin_api.run_prompt_injection_demo(simulate_llm_down=False, simulate_rpc_down=True)
            assert demo.status_code == 200
            d_body = demo.json()
            alert_ids.append(str(d_body["alert"]["id"]))
            assert d_body["gateway_result"].get("decision") == "BLOCK"
            assert d_body["gateway_result"].get("tool_result") is None
            assert str(d_body["chain_record"].get("status", "")).upper() == "PENDING"
            pending_log_ids.append(str(d_body["request_log_id"]))

        st = admin_api.chain_status().json()
        assert int(st.get("pending_count", 0)) >= 2
        for lid in pending_log_ids:
            ver = admin_api.verify_log(lid).json()
            assert ver.get("status") in {"PENDING", "NOT_ANCHORED", "RPC_UNAVAILABLE"}
            assert ver.get("verified") is False
    finally:
        for aid in alert_ids:
            _cleanup_alert(admin_api, aid)
        status = admin_api.chain_status()
        if status.status_code == 200 and status.json().get("rpc_connected"):
            admin_api.chain_retry()


@pytest.mark.tier2
def test_t2_aud_07_rpc_recovery_and_retry_confirms_queued_hashes(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T2-AUD-07: After RPC recovery, POST /audit/chain/retry anchors queued PENDING hashes to VERIFIED."""
    stop_cmd = os.environ.get("E2E_RPC_STOP_CMD", "").strip()
    start_cmd = os.environ.get("E2E_RPC_START_CMD", "").strip()

    if stop_cmd and start_cmd:
        tag = uuid4().hex[:8]
        agent_id: str | None = None
        _run_shell_cmd(stop_cmd)
        try:
            sim_resp = admin_api.simulator_execute(
                "support_agent",
                "finance_records",
                "read",
                {"record_id": f"FIN-RETRY-{tag}"},
            )
            assert sim_resp.status_code == 200
            log_id = str(sim_resp.json()["request_id"])

            ag_resp = admin_api.create_agent(f"RpcRetry {tag}", f"rpcretry_{tag}", "RPC retry check")
            assert ag_resp.status_code == 201
            agent_id = str(ag_resp.json()["agent"]["id"])
            perm_resp = admin_api.put_permission(agent_id, "customer_db", "read", "*", "BLOCK")
            assert perm_resp.status_code == 200
            change_id = str(perm_resp.json()["permission_change"]["id"])
        finally:
            _run_shell_cmd(start_cmd)

        try:
            retry_resp = admin_api.chain_retry()
            assert retry_resp.status_code == 200
            retry_body = retry_resp.json()
            assert int(retry_body.get("attempted", 0)) >= 2
            assert int(retry_body.get("confirmed", 0)) >= 2
            assert int(retry_body.get("still_pending", 0)) == 0

            v_log = admin_api.wait_for_verification(log_id, record_type="REQUEST_LOG", timeout=15.0)
            assert v_log.get("status") == "VERIFIED"
            assert v_log.get("verified") is True

            v_chg = admin_api.wait_for_verification(change_id, record_type="PERMISSION_CHANGE", timeout=15.0)
            assert v_chg.get("status") == "VERIFIED"
            assert v_chg.get("verified") is True
        finally:
            if agent_id is not None:
                admin_api.set_agent_status(agent_id, False)
        return

    alert_ids: list[str] = []
    log_ids: list[str] = []
    try:
        for _ in range(2):
            demo = admin_api.run_prompt_injection_demo(simulate_llm_down=False, simulate_rpc_down=True)
            assert demo.status_code == 200
            d_body = demo.json()
            alert_ids.append(str(d_body["alert"]["id"]))
            assert str(d_body["chain_record"].get("status", "")).upper() == "PENDING"
            log_ids.append(str(d_body["request_log_id"]))

        retry_resp = admin_api.chain_retry()
        assert retry_resp.status_code == 200
        retry_body = retry_resp.json()
        assert int(retry_body.get("attempted", 0)) >= 2
        assert int(retry_body.get("confirmed", 0)) >= 2
        assert int(retry_body.get("still_pending", 0)) == 0

        for lid in log_ids:
            ver = admin_api.wait_for_verification(lid, record_type="REQUEST_LOG", timeout=15.0)
            assert ver.get("status") == "VERIFIED"
            assert ver.get("verified") is True
    finally:
        for aid in alert_ids:
            _cleanup_alert(admin_api, aid)
