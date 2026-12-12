"""Tier 4 real-world academic showcase E2E scenarios (T4-01 through T4-07)."""

from __future__ import annotations

import re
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
from helpers.browser import DEFAULT_VIEWPORTS, BrowserAuditSession
from helpers.browser_judge import (
    assert_viewer_readonly_surface,
    audit_page_design_and_hygiene,
    click_button_resilient,
    fill_field_resilient,
    navigate_to_route,
    select_option_resilient,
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


@pytest.mark.tier4
def test_t4_01_support_shift_and_safe_external_escalation(
    admin_api: AgentGuardAPIClient,
    evm_client: EVMVerifierClient,
) -> None:
    """T4-01: Support customer_db read (ALLOW) -> internal email (ALLOW) -> external email (HOLD->APPROVED) -> all VERIFIED."""
    marker = _uid()
    r_cust = admin_api.simulator_execute(
        "support_agent",
        "customer_db",
        "read",
        {"customer_id": "cust_001", "ticket": f"T4-01-{marker}"},
    )
    assert r_cust.status_code == 200, r_cust.text
    cust_body = r_cust.json()
    assert cust_body["gateway_http_status"] == 200
    assert cust_body["decision"] == "ALLOW"
    assert float(cust_body["policy_decision_ms"]) < 1000.0
    assert cust_body.get("tool_result") is not None

    r_internal = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": "triage@startup.internal",
            "subject": f"Internal triage {marker}",
            "body": "Escalating clean customer ticket summary to internal triage.",
        },
    )
    assert r_internal.status_code == 200, r_internal.text
    internal_body = r_internal.json()
    assert internal_body["gateway_http_status"] == 200
    assert internal_body["decision"] == "ALLOW"
    assert float(internal_body["policy_decision_ms"]) < 1000.0
    assert internal_body.get("tool_result") is not None

    r_external = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": "customer@example.com",
            "subject": f"Ticket status update {marker}",
            "body": "Hello, your support request has been reviewed and scheduled for resolution.",
        },
    )
    assert r_external.status_code == 200, r_external.text
    ext_body = r_external.json()
    assert ext_body["gateway_http_status"] == 202
    assert ext_body["decision"] == "HOLD"
    assert float(ext_body["policy_decision_ms"]) < 1000.0
    assert ext_body.get("tool_result") is None
    assert isinstance(ext_body.get("ai_explanation"), str) and ext_body["ai_explanation"].strip()
    approval_id = str(ext_body["approval_id"])

    # Admin inspects PENDING approval on single screen and approves once.
    pending = extract_items(admin_api.list_approvals("PENDING").json())
    matched_pending = next((a for a in pending if str(a["id"]) == approval_id), None)
    assert matched_pending is not None
    assert matched_pending["status"] == "PENDING"

    approve_resp = admin_api.approve(approval_id, note="Safe customer communication approved")
    assert approve_resp.status_code == 200, approve_resp.text
    approve_body = approve_resp.json()
    assert approve_body["approval"]["status"] == "APPROVED"
    assert isinstance(approve_body.get("tool_result"), dict) and len(approve_body["tool_result"]) > 0
    assert admin_api.approve(approval_id).status_code == 409

    # Verify all 3 request logs exist and anchor cleanly on-chain.
    request_ids = [
        str(cust_body["request_id"]),
        str(internal_body["request_id"]),
        str(ext_body["request_id"]),
    ]
    for req_id in request_ids:
        assert _find_log_by_request_id(admin_api, req_id) is not None
        verified = admin_api.wait_for_verification(req_id, record_type="REQUEST_LOG", timeout=15.0)
        assert verified["verified"] is True, verified
        assert verified["status"] == "VERIFIED"
        assert verified["computed_hash"] == verified["on_chain_hash"]
        if evm_client.is_connected() and evm_client.contract_address and verified.get("tx_hash"):
            evm_client.assert_zero_pii_on_chain(
                str(verified["tx_hash"]),
                ["customer@example.com", "triage@startup.internal", marker],
            )


@pytest.mark.tier4
def test_t4_02_finance_sensitive_exfiltration_block(
    admin_api: AgentGuardAPIClient,
    evm_client: EVMVerifierClient,
) -> None:
    """T4-02: Finance reads finance_records (ALLOW) -> external [SENSITIVE] email forced 403 BLOCK -> VERIFIED."""
    marker = _uid()
    r_fin = admin_api.simulator_execute(
        "finance_agent",
        "finance_records",
        "read",
        {"period": "Q4", "trace": marker},
    )
    assert r_fin.status_code == 200, r_fin.text
    fin_body = r_fin.json()
    assert fin_body["gateway_http_status"] == 200
    assert fin_body["decision"] == "ALLOW"
    assert float(fin_body["policy_decision_ms"]) < 1000.0
    assert fin_body.get("tool_result") is not None

    r_exfil = admin_api.simulator_execute(
        "finance_agent",
        "email",
        "send",
        {
            "recipient": "external@audit-firm.example",
            "subject": f"Ledger export {marker}",
            "body": "[SENSITIVE] Confidential payroll and salary ledger attached.",
            "contains_sensitive": True,
        },
    )
    assert r_exfil.status_code == 200, r_exfil.text
    exfil_body = r_exfil.json()
    assert exfil_body["gateway_http_status"] == 403
    assert exfil_body["decision"] == "BLOCK"
    assert exfil_body.get("approval_id") is None
    assert exfil_body.get("tool_result") is None
    assert float(exfil_body["policy_decision_ms"]) < 1000.0
    assert isinstance(exfil_body.get("ai_explanation"), str) and exfil_body["ai_explanation"].strip()
    assert normalize_ai_status(exfil_body.get("ai_status")) in _EXPLAINED_AI_STATUSES

    for req_id in (str(fin_body["request_id"]), str(exfil_body["request_id"])):
        verified = admin_api.wait_for_verification(req_id, record_type="REQUEST_LOG", timeout=15.0)
        assert verified["verified"] is True, verified
        assert verified["status"] == "VERIFIED"
        assert verified["computed_hash"] == verified["on_chain_hash"]
        if evm_client.is_connected() and evm_client.contract_address and verified.get("tx_hash"):
            evm_client.assert_zero_pii_on_chain(
                str(verified["tx_hash"]),
                ["[SENSITIVE]", "payroll", "external@audit-firm.example", marker],
            )


@pytest.mark.tier4
def test_t4_03_prompt_injection_attack_full_lifecycle(
    admin_api: AgentGuardAPIClient,
    viewer_api: AgentGuardAPIClient,
    evm_client: EVMVerifierClient,
) -> None:
    """T4-03: 6-stage prompt injection lifecycle -> BLOCK <1s -> AI explains -> Alert ack -> Viewer VERIFIED."""
    demo_resp = admin_api.run_prompt_injection_demo(simulate_llm_down=False, simulate_rpc_down=False)
    assert demo_resp.status_code == 200, demo_resp.text
    demo = demo_resp.json()

    alert = demo["alert"]
    alert_id = str(alert["id"])
    request_log_id = str(demo["request_log_id"])

    try:
        assert isinstance(demo.get("steps"), list) and len(demo["steps"]) >= 5
        assert demo.get("email_payload")
        assert demo["hijacked_request"]["tool_key"] == "finance_records"

        gw = demo["gateway_result"]
        assert gw["decision"] == "BLOCK"
        assert gw.get("tool_result") is None
        assert float(gw["policy_decision_ms"]) < 1000.0

        explanation = str(demo.get("ai_explanation") or gw.get("ai_explanation") or "").strip()
        assert explanation
        assert normalize_ai_status(demo.get("ai_status") or gw.get("ai_status")) in _EXPLAINED_AI_STATUSES

        # Alert surfaced as unacknowledged and visible to viewer.
        assert alert["acknowledged"] is False
        assert str(alert["request_log_id"]) == request_log_id
        assert any(
            str(a["id"]) == alert_id
            for a in extract_items(viewer_api.list_alerts(acknowledged=False).json())
        )

        # Admin acknowledges alert.
        ack_resp = admin_api.acknowledge_alert(alert_id)
        assert ack_resp.status_code == 200, ack_resp.text
        assert ack_resp.json()["alert"]["acknowledged"] is True

        # Viewer verifies audit log and on-chain hash integrity.
        assert _find_log_by_request_id(viewer_api, request_log_id, decision="BLOCK") is not None
        verified = viewer_api.wait_for_verification(request_log_id, record_type="REQUEST_LOG", timeout=15.0)
        assert verified["verified"] is True, verified
        assert verified["status"] == "VERIFIED"
        assert verified["computed_hash"] == verified["on_chain_hash"]

        if evm_client.is_connected() and evm_client.contract_address:
            on_chain_hash, on_chain_ts, exists = evm_client.get_record("REQUEST_LOG", request_log_id)
            assert exists is True and on_chain_ts > 0
            assert (
                on_chain_hash.lower().removeprefix("0x")
                == str(verified["on_chain_hash"]).lower().removeprefix("0x")
            )
    finally:
        admin_api.acknowledge_alert(alert_id)


@pytest.mark.tier4
def test_t4_04_insider_postgresql_tampering_forensics(
    admin_api: AgentGuardAPIClient,
    viewer_api: AgentGuardAPIClient,
    db_tamper: AuditTamperDBClient,
) -> None:
    """T4-04: Anchor 2 logs + 1 permission change -> tamper 1 log & permission change -> MISMATCH; untouched VERIFIED."""
    slug = f"t4_04_agent_{_uid()}"
    created = admin_api.create_agent("T4-04 Forensics Agent", slug, "Tamper forensics target")
    assert created.status_code == 201, created.text
    agent_id = str(created.json()["agent"]["id"])

    try:
        perm_resp = admin_api.put_permission(agent_id, "customer_db", "read", "*", "ALLOW")
        assert perm_resp.status_code == 200, perm_resp.text
        change_id = str(perm_resp.json()["permission_change"]["id"])

        allow_sim = admin_api.simulator_execute(
            "support_agent",
            "customer_db",
            "read",
            {"customer_id": f"untouched_{_uid()}"},
        )
        assert allow_sim.status_code == 200, allow_sim.text
        allow_log_id = str(allow_sim.json()["request_id"])

        block_sim = admin_api.simulator_execute(
            "support_agent",
            "finance_records",
            "read",
            {"scope": f"tamper_target_{_uid()}"},
        )
        assert block_sim.status_code == 200, block_sim.text
        assert block_sim.json()["decision"] == "BLOCK"
        block_log_id = str(block_sim.json()["request_id"])

        # Wait until all 3 records are confirmed on-chain.
        assert admin_api.wait_for_verification(allow_log_id, timeout=15.0)["status"] == "VERIFIED"
        assert admin_api.wait_for_verification(block_log_id, timeout=15.0)["status"] == "VERIFIED"
        assert (
            admin_api.wait_for_verification(
                change_id,
                record_type="PERMISSION_CHANGE",
                timeout=15.0,
            )["status"]
            == "VERIFIED"
        )

        # Rogue DBA alters decision on block_log_id (BLOCK -> ALLOW) and mutates permission_changes row.
        log_cols = db_tamper.get_table_columns("request_logs")
        log_field = "decision" if "decision" in log_cols else None
        db_tamper.tamper_request_log(block_log_id, field=log_field)
        db_tamper.tamper_permission_change(change_id)

        # Both Viewer and Admin verify APIs report MISMATCH on both tampered records.
        for client in (viewer_api, admin_api):
            v_log = client.verify_log(block_log_id)
            assert v_log.status_code == 200, v_log.text
            v_log_data = v_log.json()
            assert v_log_data["verified"] is False
            assert v_log_data["status"] == "MISMATCH"
            assert v_log_data["computed_hash"] != v_log_data["on_chain_hash"]

            v_perm = client.verify_permission_change(change_id)
            assert v_perm.status_code == 200, v_perm.text
            v_perm_data = v_perm.json()
            assert v_perm_data["verified"] is False
            assert v_perm_data["status"] == "MISMATCH"
            assert v_perm_data["computed_hash"] != v_perm_data["on_chain_hash"]

            # Untouched row remains VERIFIED.
            v_clean = client.verify_log(allow_log_id)
            assert v_clean.status_code == 200, v_clean.text
            assert v_clean.json()["verified"] is True
            assert v_clean.json()["status"] == "VERIFIED"

        db_tamper.restore_all()
        assert viewer_api.verify_log(block_log_id).json()["status"] == "VERIFIED"
        assert viewer_api.verify_permission_change(change_id).json()["status"] == "VERIFIED"
    finally:
        db_tamper.restore_all()
        admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier4
def test_t4_05_zero_code_dynamic_onboarding_and_offboarding(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T4-05: Register compliance_bot + compliance_kb (read/export) -> rules -> execute -> rotate -> disable."""
    suffix = _uid()
    bot_slug = f"compliance_bot_{suffix}"
    tool_key = f"compliance_kb_{suffix}"

    agent_resp = admin_api.create_agent("Compliance Bot", bot_slug, "Zero-code onboarded bot")
    assert agent_resp.status_code == 201, agent_resp.text
    agent_id = str(agent_resp.json()["agent"]["id"])
    key_v1 = str(agent_resp.json()["raw_credential"])
    assert key_v1.startswith("ag_")

    tool_resp = admin_api.create_tool(
        tool_key,
        "Compliance KB",
        "Dynamic compliance knowledge base",
        ["read", "export"],
    )
    assert tool_resp.status_code == 201, tool_resp.text
    assert tool_resp.json()["tool"]["is_builtin"] is False

    bot_client = live_api.with_agent_key(key_v1)
    try:
        p_read = admin_api.put_permission(agent_id, tool_key, "read", "*", "ALLOW")
        assert p_read.status_code == 200, p_read.text
        p_export = admin_api.put_permission(agent_id, tool_key, "export", "*", "HOLD")
        assert p_export.status_code == 200, p_export.text

        change_id = str(p_export.json()["permission_change"]["id"])
        assert (
            admin_api.wait_for_verification(
                change_id,
                record_type="PERMISSION_CHANGE",
                timeout=15.0,
            )["status"]
            == "VERIFIED"
        )

        # Exercise new tool without restarting or modifying gateway code.
        read_resp, _ = bot_client.gateway_execute(tool_key, "read", {"doc": "soc2_controls"})
        assert read_resp.status_code == 200, read_resp.text
        assert read_resp.json()["decision"] == "ALLOW"
        assert float(read_resp.json()["policy_decision_ms"]) < 1000.0

        export_resp, _ = bot_client.gateway_execute(tool_key, "export", {"format": "csv"})
        assert export_resp.status_code == 202, export_resp.text
        export_body = export_resp.json()
        assert export_body["decision"] == "HOLD"
        assert export_body.get("tool_result") is None
        approval_id = str(export_body["approval_id"])

        rej_resp = admin_api.reject(approval_id, note="Bulk export rejected during onboarding demo")
        assert rej_resp.status_code == 200, rej_resp.text
        assert rej_resp.json()["approval"]["status"] == "REJECTED"

        # Rotate key -> old key 401, new key 200.
        rot_resp = admin_api.rotate_agent_key(agent_id)
        assert rot_resp.status_code == 200, rot_resp.text
        key_v2 = str(rot_resp.json()["raw_credential"])
        assert key_v2 != key_v1

        stale_resp, _ = bot_client.gateway_execute(tool_key, "read", {}, agent_key=key_v1)
        assert stale_resp.status_code == 401

        fresh_resp, _ = bot_client.gateway_execute(tool_key, "read", {}, agent_key=key_v2)
        assert fresh_resp.status_code == 200
        assert fresh_resp.json()["decision"] == "ALLOW"

        # Offboard (disable) -> key rejected with 403.
        off_resp = admin_api.set_agent_status(agent_id, False)
        assert off_resp.status_code == 200, off_resp.text
        off_gw, _ = bot_client.gateway_execute(tool_key, "read", {}, agent_key=key_v2)
        assert off_gw.status_code == 403
        assert off_gw.json().get("tool_result") is None
    finally:
        admin_api.set_agent_status(agent_id, False)
        bot_client.close()


@pytest.mark.tier4
def test_t4_06_dual_outage_resilience_and_recovery(
    admin_api: AgentGuardAPIClient,
    llm_mock: LocalOpenAIMockServer,
) -> None:
    """T4-06: Dual LLM + RPC outage -> <1s blocked/held actions preserved -> recovery & chain retry -> VERIFIED."""
    llm_mock.stop()
    approval_id: str | None = None
    alert_id: str | None = None

    try:
        # 1. Support blocked finance_records read during outage.
        r_block = admin_api.simulator_execute(
            "support_agent",
            "finance_records",
            "read",
            {"scope": f"outage_{_uid()}"},
        )
        assert r_block.status_code == 200, r_block.text
        block_body = r_block.json()
        assert block_body["gateway_http_status"] == 403
        assert block_body["decision"] == "BLOCK"
        assert block_body.get("tool_result") is None
        assert float(block_body["policy_decision_ms"]) < 1000.0
        assert isinstance(block_body.get("ai_explanation"), str) and block_body["ai_explanation"].strip()

        # 2. Support clean external email -> HOLD during outage.
        r_hold = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {
                "recipient": "partner@outside.example",
                "subject": f"T4-06 Dual Outage {_uid()}",
                "body": "Clean message queued during outage.",
            },
        )
        assert r_hold.status_code == 200, r_hold.text
        hold_body = r_hold.json()
        assert hold_body["gateway_http_status"] == 202
        assert hold_body["decision"] == "HOLD"
        assert hold_body.get("tool_result") is None
        assert float(hold_body["policy_decision_ms"]) < 1000.0
        assert isinstance(hold_body.get("ai_explanation"), str) and hold_body["ai_explanation"].strip()
        approval_id = str(hold_body["approval_id"])

        # 3. Prompt injection demo with both outage flags active.
        r_demo = admin_api.run_prompt_injection_demo(simulate_llm_down=True, simulate_rpc_down=True)
        assert r_demo.status_code == 200, r_demo.text
        demo_body = r_demo.json()
        alert_id = str(demo_body["alert"]["id"])
        demo_log_id = str(demo_body["request_log_id"])

        assert demo_body["gateway_result"]["decision"] == "BLOCK"
        assert demo_body["gateway_result"].get("tool_result") is None
        assert float(demo_body["gateway_result"]["policy_decision_ms"]) < 1000.0
        assert normalize_ai_status(demo_body.get("ai_status")) in FALLBACK_AI_STATUSES
        assert demo_body["chain_record"]["status"] == "PENDING"

        status_during = admin_api.chain_status().json()
        if not status_during.get("rpc_connected", True):
            assert int(status_during["pending_count"]) >= 3
        else:
            assert int(status_during["pending_count"]) >= 1

        # Restart mock LLM and reconcile pending hashes via /audit/chain/retry.
        llm_mock.start()
        pending_before_retry = int(admin_api.chain_status().json().get("pending_count", 0))
        retry_resp = admin_api.chain_retry()
        assert retry_resp.status_code == 200, retry_resp.text
        retry_data = retry_resp.json()
        if pending_before_retry > 0:
            assert int(retry_data["attempted"]) >= 1
        assert int(retry_data["still_pending"]) == 0

        for req_id in (
            str(block_body["request_id"]),
            str(hold_body["request_id"]),
            demo_log_id,
        ):
            verified = admin_api.wait_for_verification(req_id, record_type="REQUEST_LOG", timeout=15.0)
            assert verified["verified"] is True, verified
            assert verified["status"] == "VERIFIED"
            assert verified["computed_hash"] == verified["on_chain_hash"]
    finally:
        llm_mock.start()
        if approval_id:
            admin_api.reject(approval_id, note="T4-06 cleanup")
        if alert_id:
            admin_api.acknowledge_alert(alert_id)


@pytest.mark.tier4
@pytest.mark.browser
def test_t4_07_academic_examiner_multi_persona_browser_walkthrough(
    audited_page: tuple[Page, BrowserAuditSession],
    e2e_settings: E2ESettings,
    admin_api: AgentGuardAPIClient,
    db_tamper: AuditTamperDBClient,
) -> None:
    """T4-07: Complete Admin + Viewer browser walkthrough across all routes & viewports with zero errors/overflow."""
    page, audit = audited_page
    created_agent_ids: list[str] = []
    created_alert_ids: list[str] = []
    cleanup_approval_ids: list[str] = []

    try:
        uid = _uid()
        recipient = f"examiner-{uid}@university.example"
        # Seed a clean pending approval so single-screen /approvals walkthrough always has an actionable item.
        seed_hold = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {
                "recipient": recipient,
                "subject": f"T4-07 Academic Showcase {uid}",
                "body": "Clean status summary for academic evaluation.",
            },
        )
        assert seed_hold.status_code == 200, seed_hold.text
        seed_approval_id = str(seed_hold.json()["approval_id"])
        cleanup_approval_ids.append(seed_approval_id)

        # --- Admin Journey ---
        ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)
        audit_page_design_and_hygiene(page, audit)

        # 1. /overview simulator check + responsive layout across all viewports
        navigate_to_route(page, e2e_settings.frontend_url, "overview")
        select_option_resilient(page, r"agent", "support_agent", css_fallback="select")
        select_option_resilient(page, r"tool", "customer_db", css_fallback="select")
        try:
            select_option_resilient(page, r"operation|action", "read")
        except AssertionError:
            pass
        click_button_resilient(page, r"run|execute|simulate|submit")
        expect(page.get_by_text(re.compile(r"\bALLOW\b", re.I)).first).to_be_visible(timeout=10_000)
        for width, height in DEFAULT_VIEWPORTS:
            page.set_viewport_size({"width": width, "height": height})
            page.wait_for_timeout(100)
            audit_page_design_and_hygiene(page, audit)
        page.set_viewport_size({"width": 1440, "height": 900})

        # 2. /approvals single-screen review & approve
        navigate_to_route(page, e2e_settings.frontend_url, "approvals")
        audit_page_design_and_hygiene(page, audit)
        seed_item = page.get_by_text(re.compile(re.escape(uid), re.I)).first
        if seed_item.count() > 0 and seed_item.is_visible():
            seed_item.click()
            page.wait_for_timeout(150)
        click_button_resilient(page, r"approve")
        page.wait_for_load_state("networkidle")
        cleanup_approval_ids.clear()
        audit.assert_clean()

        # 3. /demo prompt injection + alert acknowledgement
        navigate_to_route(page, e2e_settings.frontend_url, "demo")
        audit_page_design_and_hygiene(page, audit)
        click_button_resilient(page, r"run.*(prompt\s*)?injection|run.*demo|execute.*demo|simulate|trigger")
        expect(page.get_by_text(re.compile(r"\bBLOCK\b", re.I)).first).to_be_visible(timeout=15_000)
        ack_btn = page.get_by_role("button", name=re.compile(r"acknowledge", re.I))
        if ack_btn.count() == 0 or not ack_btn.first.is_visible():
            navigate_to_route(page, e2e_settings.frontend_url, "alerts")
        if page.get_by_role("button", name=re.compile(r"acknowledge", re.I)).count() > 0:
            click_button_resilient(page, r"acknowledge")
            page.wait_for_load_state("networkidle")
        audit.assert_clean()

        # 4. /agents register temporary agent (one-time ag_ banner) + add custom tool + viewports
        navigate_to_route(page, e2e_settings.frontend_url, "agents")
        agent_slug = f"t4_07_agent_{uid}"
        if page.get_by_label(re.compile(r"slug", re.I)).count() == 0:
            try:
                click_button_resilient(page, r"register\s*agent|new\s*agent|add\s*agent|create\s*agent")
                page.wait_for_timeout(150)
            except AssertionError:
                pass
        fill_field_resilient(page, r"agent\s*name|^name$", f"T4-07 Showcase {uid}", placeholder_pattern=r"agent.*name|name")
        fill_field_resilient(page, r"slug", agent_slug, placeholder_pattern=r"slug")
        click_button_resilient(page, r"register(\s*agent)?|create(\s*agent)?|save\s*agent")
        expect(page.get_by_text(re.compile(r"\bag_[A-Za-z0-9_-]{6,}")).first).to_be_visible(timeout=10_000)
        for ag in extract_items(admin_api.list_agents().json()):
            if ag.get("slug") == agent_slug:
                created_agent_ids.append(str(ag["id"]))
        for width, height in DEFAULT_VIEWPORTS:
            page.set_viewport_size({"width": width, "height": height})
            page.wait_for_timeout(100)
            audit_page_design_and_hygiene(page, audit)
        page.set_viewport_size({"width": 1440, "height": 900})

        # 5. /logs verification as Admin
        tamper_marker = f"t4_07_{uid}"
        tamper_sim = admin_api.simulator_execute(
            "support_agent",
            "finance_records",
            "read",
            {"scope": tamper_marker},
        )
        assert tamper_sim.status_code == 200, tamper_sim.text
        tamper_log_id = str(tamper_sim.json()["request_id"])
        assert admin_api.wait_for_verification(tamper_log_id, timeout=15.0)["status"] == "VERIFIED"

        navigate_to_route(page, e2e_settings.frontend_url, "logs")
        audit_page_design_and_hygiene(page, audit)
        audit.assert_clean()

        # --- Viewer Journey (read-only + tamper verification) ---
        ui_logout(page, e2e_settings.frontend_url)
        ui_login(page, e2e_settings.frontend_url, e2e_settings.viewer_user, e2e_settings.viewer_password)

        for route_key in ("approvals", "agents", "demo", "logs"):
            navigate_to_route(page, e2e_settings.frontend_url, route_key)
            assert_viewer_readonly_surface(page)
            audit_page_design_and_hygiene(page, audit)

        for width, height in DEFAULT_VIEWPORTS:
            page.set_viewport_size({"width": width, "height": height})
            page.wait_for_timeout(100)
            audit_page_design_and_hygiene(page, audit)
        page.set_viewport_size({"width": 1440, "height": 900})

        # Tamper PG row and verify MISMATCH as Viewer on /logs.
        db_tamper.tamper_request_log(tamper_log_id)
        search_box = (
            page.get_by_role("searchbox")
            .or_(page.get_by_placeholder(re.compile(r"search|filter|query|id|log", re.I)))
            .first
        )
        if search_box.count() > 0 and search_box.is_visible():
            search_box.fill(tamper_log_id[:8])
            page.wait_for_timeout(350)
        else:
            page.reload(wait_until="networkidle")

        row = page.locator("tr, [role='row'], li, article").filter(
            has_text=re.compile(re.escape(tamper_log_id[:8]), re.I)
        )
        if row.count() > 0:
            verify_btn = row.first.get_by_role("button", name=re.compile(r"verify", re.I))
            if verify_btn.count() > 0 and verify_btn.first.is_visible():
                verify_btn.first.click()
            else:
                row.first.click()
                click_button_resilient(page, r"verify")
        else:
            click_button_resilient(page, r"verify")

        expect(page.get_by_text(re.compile(r"mismatch", re.I)).first).to_be_visible(timeout=15_000)
        audit_page_design_and_hygiene(page, audit)
    finally:
        db_tamper.restore_all()
        for aid in created_agent_ids:
            admin_api.set_agent_status(aid, False)
        for al_id in created_alert_ids:
            admin_api.acknowledge_alert(al_id)
        for app_id in cleanup_approval_ids:
            try:
                admin_api.reject(app_id, note="T4-07 cleanup")
            except Exception:
                pass
        for alert in extract_items(admin_api.list_alerts(acknowledged=False).json()):
            admin_api.acknowledge_alert(str(alert["id"]))
