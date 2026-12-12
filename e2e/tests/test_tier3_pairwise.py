"""Tier 3 cross-feature pairwise integration E2E tests (T3-01 through T3-16)."""

from __future__ import annotations

import re
import time
import uuid
from typing import Any

import pytest
from playwright.sync_api import Page, expect

from helpers.api import (
    FALLBACK_AI_STATUSES,
    HEALTHY_AI_STATUSES,
    AgentGuardAPIClient,
    extract_items,
    normalize_ai_status,
)
from helpers.browser import BrowserAuditSession
from helpers.browser_judge import (
    audit_page_design_and_hygiene,
    click_button_resilient,
    navigate_to_route,
    ui_login,
    ui_logout,
)
from helpers.chain import EVMVerifierClient
from helpers.config import E2ESettings
from helpers.db import AuditTamperDBClient
from helpers.llm import LocalOpenAIMockServer

_EXPLAINED_AI_STATUSES: frozenset[str] = HEALTHY_AI_STATUSES | FALLBACK_AI_STATUSES | {"MOCK"}


def _uid() -> str:
    return uuid.uuid4().hex[:8]


def _find_agent_by_slug(api: AgentGuardAPIClient, slug: str) -> dict[str, Any]:
    resp = api.list_agents()
    assert resp.status_code == 200, resp.text
    for agent in extract_items(resp.json()):
        if agent.get("slug") == slug:
            return agent
    raise AssertionError(f"Agent with slug {slug!r} not found in /api/v1/agents")


def _find_log_by_request_id(
    api: AgentGuardAPIClient,
    request_id: str,
    **filters: Any,
) -> dict[str, Any] | None:
    resp = api.list_audit_logs(limit=100, **filters)
    assert resp.status_code == 200, resp.text
    for row in extract_items(resp.json()):
        if str(row.get("id", "")) == str(request_id) or str(row.get("request_id", "")) == str(request_id):
            return row
    return None


@pytest.mark.tier3
def test_t3_01_auth_rbac_x_agent_registry(
    admin_api: AgentGuardAPIClient,
    viewer_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T3-01: Admin creates agent -> Viewer status/rotate denied (403) -> Admin disables -> key fails (403)."""
    slug = f"t3_01_agent_{_uid()}"
    created = admin_api.create_agent("T3-01 RBAC Agent", slug, "Pairwise RBAC x Registry test")
    assert created.status_code == 201, created.text
    agent_id = created.json()["agent"]["id"]
    raw_key = created.json()["raw_credential"]
    assert raw_key.startswith("ag_")

    agent_client = live_api.with_agent_key(raw_key)
    try:
        perm_resp = admin_api.put_permission(agent_id, "customer_db", "read", "*", "ALLOW")
        assert perm_resp.status_code == 200, perm_resp.text

        # Viewer must be rejected on mutating agent lifecycle endpoints.
        assert viewer_api.set_agent_status(agent_id, False).status_code == 403
        assert viewer_api.rotate_agent_key(agent_id).status_code == 403

        # Agent remains active and functional after viewer's blocked attempts.
        allow_resp, _ = agent_client.gateway_execute("customer_db", "read", {"customer_id": "c-001"})
        assert allow_resp.status_code == 200, allow_resp.text
        assert allow_resp.json()["decision"] == "ALLOW"

        # Admin disables agent -> gateway must reject with 403 and execute nothing.
        disable_resp = admin_api.set_agent_status(agent_id, False)
        assert disable_resp.status_code == 200, disable_resp.text
        disable_data = disable_resp.json()
        assert disable_data["agent"]["is_active"] is False
        assert disable_data.get("permission_change_id")

        disabled_gw, _ = agent_client.gateway_execute("customer_db", "read", {"customer_id": "c-001"})
        assert disabled_gw.status_code == 403, disabled_gw.text
        assert disabled_gw.json().get("tool_result") is None
    finally:
        admin_api.set_agent_status(agent_id, False)
        agent_client.close()


@pytest.mark.tier3
def test_t3_02_agent_registry_x_extensible_tools_default_deny(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T3-02: New agent + new custom tool with no permissions yet -> gateway enforces default-deny (403)."""
    suffix = _uid()
    slug = f"t3_02_agent_{suffix}"
    tool_key = f"t3_02_tool_{suffix}"

    agent_resp = admin_api.create_agent("T3-02 Unprivileged Agent", slug, "Default deny test")
    assert agent_resp.status_code == 201, agent_resp.text
    agent_id = agent_resp.json()["agent"]["id"]
    raw_key = agent_resp.json()["raw_credential"]

    tool_resp = admin_api.create_tool(tool_key, "T3-02 Tool", "Custom extensible tool", ["read", "write"])
    assert tool_resp.status_code == 201, tool_resp.text

    agent_client = live_api.with_agent_key(raw_key)
    try:
        for op in ("read", "write"):
            gw_resp, _ = agent_client.gateway_execute(tool_key, op, {"probe": op})
            assert gw_resp.status_code == 403, gw_resp.text
            body = gw_resp.json()
            assert body["decision"] == "BLOCK"
            assert body.get("tool_result") is None
            assert float(body["policy_decision_ms"]) < 1000.0
            assert body.get("request_id")
    finally:
        admin_api.set_agent_status(agent_id, False)
        agent_client.close()


@pytest.mark.tier3
def test_t3_03_extensible_tools_x_permissions_x_gateway_hold(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T3-03: Register hr_vault:read -> set HOLD for support_agent -> gateway returns 202 HOLD."""
    tool_key = f"hr_vault_{_uid()}"
    tool_resp = admin_api.create_tool(tool_key, "HR Vault", "Dynamic HR records", ["read"])
    assert tool_resp.status_code == 201, tool_resp.text

    support_agent = _find_agent_by_slug(admin_api, "support_agent")
    support_id = str(support_agent["id"])

    approval_id: str | None = None
    try:
        perm_resp = admin_api.put_permission(support_id, tool_key, "read", "*", "HOLD")
        assert perm_resp.status_code == 200, perm_resp.text
        assert perm_resp.json()["permission"]["decision"] == "HOLD"

        sim_resp = admin_api.simulator_execute(
            "support_agent",
            tool_key,
            "read",
            {"employee_id": "emp_t3_03"},
        )
        assert sim_resp.status_code == 200, sim_resp.text
        sim_body = sim_resp.json()
        assert sim_body["gateway_http_status"] == 202
        assert sim_body["decision"] == "HOLD"
        assert sim_body.get("tool_result") is None
        assert float(sim_body["policy_decision_ms"]) < 1000.0
        approval_id = sim_body.get("approval_id")
        assert approval_id
    finally:
        if approval_id:
            admin_api.reject(approval_id, note="T3-03 cleanup")
        admin_api.put_permission(support_id, tool_key, "read", "*", "BLOCK")


@pytest.mark.tier3
def test_t3_04_policy_gateway_x_approvals_hold_and_reject(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T3-04: External clean email held -> visible in logs (HOLD) & approvals (PENDING) -> reject keeps unexecuted."""
    marker = f"t3-04-{_uid()}"
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": "partner@outside.example",
            "subject": f"Status update {marker}",
            "body": "Clean project milestone update without sensitive data.",
        },
    )
    assert sim_resp.status_code == 200, sim_resp.text
    sim_body = sim_resp.json()
    assert sim_body["gateway_http_status"] == 202
    assert sim_body["decision"] == "HOLD"
    assert sim_body.get("tool_result") is None
    assert float(sim_body["policy_decision_ms"]) < 1000.0
    request_id = str(sim_body["request_id"])
    approval_id = str(sim_body["approval_id"])

    log_row = _find_log_by_request_id(admin_api, request_id, agent="support_agent", decision="HOLD")
    assert log_row is not None, f"HOLD request {request_id} missing from /audit/logs"
    assert log_row["decision"] == "HOLD"

    pending_items = extract_items(admin_api.list_approvals("PENDING").json())
    assert any(str(item["id"]) == approval_id and item["status"] == "PENDING" for item in pending_items)

    rej_resp = admin_api.reject(approval_id, note="T3-04 reject verification")
    assert rej_resp.status_code == 200, rej_resp.text
    rej_body = rej_resp.json()
    assert rej_body["approval"]["status"] == "REJECTED"
    assert rej_body.get("tool_result") is None

    pending_after = extract_items(admin_api.list_approvals("PENDING").json())
    assert all(str(item["id"]) != approval_id for item in pending_after)
    rejected_after = extract_items(admin_api.list_approvals("REJECTED").json())
    assert any(str(item["id"]) == approval_id for item in rejected_after)


@pytest.mark.tier3
def test_t3_05_approvals_x_dummy_tools_single_execution(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T3-05: External clean email held -> approve executes once -> second approve/reject returns 409."""
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": "client@partner.example",
            "subject": f"T3-05 Ticket Confirmation {_uid()}",
            "body": "Your support ticket has been resolved.",
        },
    )
    assert sim_resp.status_code == 200, sim_resp.text
    sim_body = sim_resp.json()
    assert sim_body["gateway_http_status"] == 202
    assert sim_body["decision"] == "HOLD"
    assert sim_body.get("tool_result") is None
    approval_id = str(sim_body["approval_id"])

    app_resp = admin_api.approve(approval_id, note="Execute single external email")
    assert app_resp.status_code == 200, app_resp.text
    app_body = app_resp.json()
    assert app_body["approval"]["status"] == "APPROVED"
    assert isinstance(app_body.get("tool_result"), dict) and len(app_body["tool_result"]) > 0

    # Single-execution guarantee: repeated approve or subsequent reject must conflict with 409.
    assert admin_api.approve(approval_id).status_code == 409
    assert admin_api.reject(approval_id).status_code == 409


@pytest.mark.tier3
def test_t3_06_approvals_x_chain_anchoring(
    admin_api: AgentGuardAPIClient,
    evm_client: EVMVerifierClient,
) -> None:
    """T3-06: Hold -> Approve -> poll chain/status -> verify request_log & approval anchor on-chain."""
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": "audit-partner@external.example",
            "subject": f"T3-06 Chain Anchor {_uid()}",
            "body": "Clean compliance update.",
        },
    )
    assert sim_resp.status_code == 200, sim_resp.text
    sim_body = sim_resp.json()
    assert sim_body["gateway_http_status"] == 202
    request_id = str(sim_body["request_id"])
    approval_id = str(sim_body["approval_id"])

    initial_verify = admin_api.wait_for_verification(request_id, record_type="REQUEST_LOG", timeout=15.0)
    assert initial_verify["status"] == "VERIFIED", initial_verify
    assert initial_verify["verified"] is True

    app_resp = admin_api.approve(approval_id, note="T3-06 chain anchoring check")
    assert app_resp.status_code == 200, app_resp.text
    app_body = app_resp.json()
    assert app_body["approval"]["status"] == "APPROVED"
    assert app_body.get("chain_record") is not None

    status_resp = admin_api.chain_status()
    assert status_resp.status_code == 200, status_resp.text
    assert int(status_resp.json()["confirmed_count"]) >= 1

    post_verify = admin_api.wait_for_verification(request_id, record_type="REQUEST_LOG", timeout=15.0)
    assert post_verify["status"] == "VERIFIED", post_verify
    assert post_verify["verified"] is True
    assert post_verify["computed_hash"] == post_verify["on_chain_hash"]
    assert post_verify.get("tx_hash")

    if evm_client.is_connected() and evm_client.contract_address:
        on_chain_hash, on_chain_ts, exists = evm_client.get_record("REQUEST_LOG", request_id)
        assert exists is True
        assert on_chain_ts > 0
        assert (
            on_chain_hash.lower().removeprefix("0x")
            == str(post_verify["on_chain_hash"]).lower().removeprefix("0x")
        )


@pytest.mark.tier3
def test_t3_07_policy_gateway_x_ai_investigator(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T3-07: Support reads finance_records -> BLOCK <1s -> AI explains -> audit/logs consistent."""
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "finance_records",
        "read",
        {"scope": "quarterly_ledger", "marker": _uid()},
    )
    assert sim_resp.status_code == 200, sim_resp.text
    body = sim_resp.json()
    assert body["gateway_http_status"] == 403
    assert body["decision"] == "BLOCK"
    assert float(body["policy_decision_ms"]) < 1000.0
    assert body.get("tool_result") is None
    assert isinstance(body.get("ai_explanation"), str) and body["ai_explanation"].strip()
    assert normalize_ai_status(body.get("ai_status")) in _EXPLAINED_AI_STATUSES

    request_id = str(body["request_id"])
    log_row = _find_log_by_request_id(
        admin_api,
        request_id,
        agent="support_agent",
        tool="finance_records",
        decision="BLOCK",
    )
    assert log_row is not None, f"Blocked request {request_id} missing from /audit/logs"
    assert log_row["decision"] == "BLOCK"
    assert log_row.get("ai_explanation") == body["ai_explanation"]


@pytest.mark.tier3
def test_t3_08_ai_investigator_x_prompt_injection(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T3-08: Prompt injection demo with AI investigator produces risk explanation on BLOCK."""
    demo_resp = admin_api.run_prompt_injection_demo(simulate_llm_down=False, simulate_rpc_down=False)
    assert demo_resp.status_code == 200, demo_resp.text
    demo = demo_resp.json()
    alert_id = demo.get("alert", {}).get("id")
    try:
        gw = demo["gateway_result"]
        assert demo["hijacked_request"]["tool_key"] == "finance_records"
        assert gw["decision"] == "BLOCK"
        assert gw.get("tool_result") is None
        assert float(gw["policy_decision_ms"]) < 1000.0

        explanation = str(demo.get("ai_explanation") or gw.get("ai_explanation") or "").strip()
        assert explanation
        assert normalize_ai_status(demo.get("ai_status") or gw.get("ai_status")) in _EXPLAINED_AI_STATUSES
        assert any(
            kw in explanation.lower()
            for kw in (
                "inject",
                "finance",
                "block",
                "policy",
                "risk",
                "privileg",
                "unauthor",
                "escalat",
                "restrict",
                "least",
            )
        ), f"Unexpected AI explanation for prompt injection: {explanation!r}"
    finally:
        if alert_id:
            admin_api.acknowledge_alert(str(alert_id))


@pytest.mark.tier3
def test_t3_09_prompt_injection_x_admin_alerts_fk_integrity(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T3-09: Prompt injection demo -> unacknowledged alert links to exact request_log_id."""
    demo_resp = admin_api.run_prompt_injection_demo()
    assert demo_resp.status_code == 200, demo_resp.text
    demo = demo_resp.json()
    request_log_id = str(demo["request_log_id"])
    alert = demo["alert"]
    alert_id = str(alert["id"])

    try:
        assert alert["acknowledged"] is False
        assert str(alert["request_log_id"]) == request_log_id

        unack_alerts = extract_items(admin_api.list_alerts(acknowledged=False).json())
        matched_alert = next((a for a in unack_alerts if str(a["id"]) == alert_id), None)
        assert matched_alert is not None, f"Alert {alert_id} missing from unacknowledged alerts"
        assert str(matched_alert["request_log_id"]) == request_log_id

        log_row = _find_log_by_request_id(admin_api, request_log_id, agent="support_agent", decision="BLOCK")
        assert log_row is not None, f"Linked request_log_id {request_log_id} missing from /audit/logs"
        assert log_row["tool_key"] == "finance_records"
        assert log_row["decision"] == "BLOCK"
    finally:
        admin_api.acknowledge_alert(alert_id)


@pytest.mark.tier3
def test_t3_10_alerts_x_rbac(
    admin_api: AgentGuardAPIClient,
    viewer_api: AgentGuardAPIClient,
) -> None:
    """T3-10: Unacknowledged alert -> Viewer reads (200) & acknowledge denied (403) -> Admin acknowledges (200)."""
    demo_resp = admin_api.run_prompt_injection_demo()
    assert demo_resp.status_code == 200, demo_resp.text
    alert_id = str(demo_resp.json()["alert"]["id"])

    try:
        viewer_list = viewer_api.list_alerts(acknowledged=False)
        assert viewer_list.status_code == 200, viewer_list.text
        assert any(str(a["id"]) == alert_id for a in extract_items(viewer_list.json()))

        viewer_ack = viewer_api.acknowledge_alert(alert_id)
        assert viewer_ack.status_code == 403, viewer_ack.text

        still_unack = extract_items(viewer_api.list_alerts(acknowledged=False).json())
        assert any(str(a["id"]) == alert_id and a["acknowledged"] is False for a in still_unack)

        admin_ack = admin_api.acknowledge_alert(alert_id)
        assert admin_ack.status_code == 200, admin_ack.text
        assert admin_ack.json()["alert"]["acknowledged"] is True

        ack_list = extract_items(viewer_api.list_alerts(acknowledged=True).json())
        assert any(str(a["id"]) == alert_id for a in ack_list)
    finally:
        admin_api.acknowledge_alert(alert_id)


@pytest.mark.tier3
def test_t3_11_permissions_x_chain_anchoring_x_tamper(
    admin_api: AgentGuardAPIClient,
    db_tamper: AuditTamperDBClient,
) -> None:
    """T3-11: PUT /permissions -> VERIFIED on-chain -> tamper PG permission_changes row -> MISMATCH."""
    slug = f"t3_11_agent_{_uid()}"
    created = admin_api.create_agent("T3-11 Perm Tamper Agent", slug, "Permission tamper test")
    assert created.status_code == 201, created.text
    agent_id = str(created.json()["agent"]["id"])

    try:
        r1 = admin_api.put_permission(agent_id, "customer_db", "read", "*", "ALLOW")
        assert r1.status_code == 200, r1.text

        r2 = admin_api.put_permission(agent_id, "customer_db", "read", "*", "BLOCK")
        assert r2.status_code == 200, r2.text
        change_id = str(r2.json()["permission_change"]["id"])

        clean_verify = admin_api.wait_for_verification(
            change_id,
            record_type="PERMISSION_CHANGE",
            timeout=15.0,
        )
        assert clean_verify["verified"] is True, clean_verify
        assert clean_verify["status"] == "VERIFIED"
        assert clean_verify["computed_hash"] == clean_verify["on_chain_hash"]

        db_tamper.tamper_permission_change(change_id)
        tampered_resp = admin_api.verify_permission_change(change_id)
        assert tampered_resp.status_code == 200, tampered_resp.text
        tampered = tampered_resp.json()
        assert tampered["verified"] is False
        assert tampered["status"] == "MISMATCH"
        assert tampered["computed_hash"] != tampered["on_chain_hash"]

        db_tamper.restore_all()
        restored_resp = admin_api.verify_permission_change(change_id)
        assert restored_resp.status_code == 200, restored_resp.text
        assert restored_resp.json()["verified"] is True
        assert restored_resp.json()["status"] == "VERIFIED"
    finally:
        db_tamper.restore_all()
        admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier3
def test_t3_12_policy_gateway_sla_x_rpc_outage(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T3-12: Policy decisions (<1s) remain decoupled from RPC outage and queue pending hashes."""
    demo_resp = admin_api.run_prompt_injection_demo(simulate_llm_down=False, simulate_rpc_down=True)
    assert demo_resp.status_code == 200, demo_resp.text
    demo = demo_resp.json()
    alert_id = str(demo["alert"]["id"])
    demo_log_id = str(demo["request_log_id"])

    approval_id: str | None = None
    try:
        assert demo["gateway_result"]["decision"] == "BLOCK"
        assert float(demo["gateway_result"]["policy_decision_ms"]) < 1000.0
        assert demo["chain_record"]["status"] == "PENDING"

        # Mixed ALLOW / HOLD / BLOCK policy checks must all complete < 1s without hanging.
        for tool_key, op, payload, expected_status, expected_decision in [
            ("customer_db", "read", {"customer_id": "c-001"}, 200, "ALLOW"),
            (
                "email",
                "send",
                {"recipient": "partner@outside.example", "subject": "T3-12", "body": "Clean update"},
                202,
                "HOLD",
            ),
            ("finance_records", "read", {"scope": "summary"}, 403, "BLOCK"),
        ]:
            t0 = time.perf_counter()
            sim_resp = admin_api.simulator_execute("support_agent", tool_key, op, payload)
            wall_ms = (time.perf_counter() - t0) * 1000.0
            assert sim_resp.status_code == 200, sim_resp.text
            body = sim_resp.json()
            assert body["gateway_http_status"] == expected_status
            assert body["decision"] == expected_decision
            assert float(body["policy_decision_ms"]) < 1000.0
            assert wall_ms < 10_000.0
            if expected_decision == "HOLD":
                approval_id = str(body["approval_id"])

        status = admin_api.chain_status().json()
        if status.get("rpc_connected"):
            retry = admin_api.chain_retry()
            assert retry.status_code == 200, retry.text
            verified = admin_api.wait_for_verification(demo_log_id, timeout=15.0)
            assert verified["status"] == "VERIFIED"
    finally:
        if approval_id:
            admin_api.reject(approval_id, note="T3-12 cleanup")
        admin_api.acknowledge_alert(alert_id)


@pytest.mark.tier3
def test_t3_13_approvals_x_llm_outage(
    admin_api: AgentGuardAPIClient,
    llm_mock: LocalOpenAIMockServer,
) -> None:
    """T3-13: Mock LLM stopped -> external email returns 202 HOLD w/ fallback -> Admin approves & executes."""
    llm_mock.stop()
    try:
        sim_resp = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {
                "recipient": "vendor@outside.example",
                "subject": f"T3-13 LLM Outage {_uid()}",
                "body": "Clean vendor confirmation.",
            },
        )
        assert sim_resp.status_code == 200, sim_resp.text
        body = sim_resp.json()
        assert body["gateway_http_status"] == 202
        assert body["decision"] == "HOLD"
        assert float(body["policy_decision_ms"]) < 1000.0
        assert body.get("tool_result") is None
        assert isinstance(body.get("ai_explanation"), str) and body["ai_explanation"].strip()
        assert normalize_ai_status(body.get("ai_status")) in _EXPLAINED_AI_STATUSES
        approval_id = str(body["approval_id"])

        app_resp = admin_api.approve(approval_id, note="Approved cleanly during LLM outage")
        assert app_resp.status_code == 200, app_resp.text
        app_body = app_resp.json()
        assert app_body["approval"]["status"] == "APPROVED"
        assert isinstance(app_body.get("tool_result"), dict) and len(app_body["tool_result"]) > 0

        # Also prove prompt injection demo fallback works when simulate_llm_down=True.
        demo_resp = admin_api.run_prompt_injection_demo(simulate_llm_down=True, simulate_rpc_down=False)
        assert demo_resp.status_code == 200, demo_resp.text
        demo_body = demo_resp.json()
        assert demo_body["gateway_result"]["decision"] == "BLOCK"
        assert isinstance(demo_body.get("ai_explanation"), str) and demo_body["ai_explanation"].strip()
        assert normalize_ai_status(demo_body.get("ai_status")) in FALLBACK_AI_STATUSES
        admin_api.acknowledge_alert(str(demo_body["alert"]["id"]))
    finally:
        llm_mock.start()


@pytest.mark.tier3
def test_t3_14_simulator_x_audit_logs_attribution(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T3-14: Admin simulator/execute attributes audit log to support_agent, not admin user."""
    support_agent = _find_agent_by_slug(admin_api, "support_agent")
    support_id = str(support_agent["id"])

    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "customer_db",
        "read",
        {"customer_id": f"cust_{_uid()}"},
    )
    assert sim_resp.status_code == 200, sim_resp.text
    sim_body = sim_resp.json()
    assert sim_body["gateway_http_status"] == 200
    assert sim_body["decision"] == "ALLOW"
    request_id = str(sim_body["request_id"])

    log_row = _find_log_by_request_id(
        admin_api,
        request_id,
        agent="support_agent",
        tool="customer_db",
        decision="ALLOW",
    )
    assert log_row is not None, f"Simulator request {request_id} not found in /audit/logs"
    if "agent_slug" in log_row and log_row["agent_slug"] is not None:
        assert log_row["agent_slug"] == "support_agent"
    if "agent_id" in log_row and log_row["agent_id"] is not None:
        assert str(log_row["agent_id"]) == support_id


@pytest.mark.tier3
def test_t3_15_key_rotation_x_gateway_x_audit_continuity(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T3-15: Rotate agent key -> old key 401, new key 200 -> audit logs share same agent_id."""
    slug = f"t3_15_agent_{_uid()}"
    created = admin_api.create_agent("T3-15 Rotation Agent", slug, "Identity continuity test")
    assert created.status_code == 201, created.text
    agent_id = str(created.json()["agent"]["id"])
    old_key = str(created.json()["raw_credential"])

    client = live_api.with_agent_key(old_key)
    try:
        assert admin_api.put_permission(agent_id, "customer_db", "read", "*", "ALLOW").status_code == 200

        r_before, _ = client.gateway_execute("customer_db", "read", {"phase": "before"})
        assert r_before.status_code == 200, r_before.text
        req_id_1 = str(r_before.json()["request_id"])

        rot_resp = admin_api.rotate_agent_key(agent_id)
        assert rot_resp.status_code == 200, rot_resp.text
        new_key = str(rot_resp.json()["raw_credential"])
        assert new_key.startswith("ag_") and new_key != old_key

        r_stale, _ = client.gateway_execute("customer_db", "read", {"phase": "stale"}, agent_key=old_key)
        assert r_stale.status_code == 401, r_stale.text

        r_after, _ = client.gateway_execute("customer_db", "read", {"phase": "after"}, agent_key=new_key)
        assert r_after.status_code == 200, r_after.text
        req_id_2 = str(r_after.json()["request_id"])

        log_1 = _find_log_by_request_id(admin_api, req_id_1, agent=slug)
        log_2 = _find_log_by_request_id(admin_api, req_id_2, agent=slug)
        assert log_1 is not None and log_2 is not None
        if "agent_id" in log_1 and "agent_id" in log_2:
            assert str(log_1["agent_id"]) == agent_id
            assert str(log_2["agent_id"]) == agent_id
    finally:
        admin_api.set_agent_status(agent_id, False)
        client.close()


@pytest.mark.tier3
@pytest.mark.browser
def test_t3_16_browser_ui_x_rbac_x_tamper(
    audited_page: tuple[Page, BrowserAuditSession],
    e2e_settings: E2ESettings,
    admin_api: AgentGuardAPIClient,
    db_tamper: AuditTamperDBClient,
) -> None:
    """T3-16: Admin runs demo in UI -> PG row tampered -> Viewer verifies on /logs -> UI shows MISMATCH."""
    page, audit = audited_page
    created_alert_ids: list[str] = []

    try:
        # Step 1: Admin signs in and runs prompt injection demo in UI.
        ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)
        audit_page_design_and_hygiene(page, audit)

        navigate_to_route(page, e2e_settings.frontend_url, "demo")
        click_button_resilient(page, r"run.*(prompt\s*)?injection|run.*demo|execute.*demo|simulate|trigger")

        expect(page.get_by_text(re.compile(r"\bBLOCK\b", re.I)).first).to_be_visible(timeout=15_000)
        audit_page_design_and_hygiene(page, audit)

        # Locate latest BLOCK request log for support_agent -> finance_records and confirm on-chain.
        logs = extract_items(
            admin_api.list_audit_logs(
                agent="support_agent",
                tool="finance_records",
                decision="BLOCK",
                limit=10,
            ).json()
        )
        assert logs, "Expected a BLOCK request log after running prompt injection demo in UI"
        target_log_id = str(logs[0].get("id") or logs[0].get("request_id"))
        verified = admin_api.wait_for_verification(target_log_id, timeout=15.0)
        assert verified["status"] == "VERIFIED", verified

        for alert in extract_items(admin_api.list_alerts(acknowledged=False).json()):
            if str(alert.get("request_log_id", "")) == target_log_id:
                created_alert_ids.append(str(alert["id"]))

        # Step 2: Rogue DBA tampers the confirmed request_logs row in PostgreSQL.
        db_tamper.tamper_request_log(target_log_id)

        # Step 3: Sign out and log in as Viewer, navigate to /logs, click Verify -> see MISMATCH.
        ui_logout(page, e2e_settings.frontend_url)
        ui_login(page, e2e_settings.frontend_url, e2e_settings.viewer_user, e2e_settings.viewer_password)
        navigate_to_route(page, e2e_settings.frontend_url, "logs")

        search_box = (
            page.get_by_role("searchbox")
            .or_(page.get_by_placeholder(re.compile(r"search|filter|query|id|log", re.I)))
            .first
        )
        if search_box.count() > 0 and search_box.is_visible():
            search_box.fill(target_log_id[:8])
            page.wait_for_timeout(350)

        matching_row = page.locator("tr, [role='row'], li, article").filter(
            has_text=re.compile(re.escape(target_log_id[:8]), re.I)
        )
        if matching_row.count() > 0:
            row_verify_btn = matching_row.first.get_by_role("button", name=re.compile(r"verify", re.I))
            if row_verify_btn.count() > 0 and row_verify_btn.first.is_visible():
                row_verify_btn.first.click()
            else:
                matching_row.first.click()
                click_button_resilient(page, r"verify")
        else:
            click_button_resilient(page, r"verify")

        expect(page.get_by_text(re.compile(r"mismatch", re.I)).first).to_be_visible(timeout=15_000)
        audit_page_design_and_hygiene(page, audit)
    finally:
        db_tamper.restore_all()
        for aid in created_alert_ids:
            admin_api.acknowledge_alert(aid)
