"""Tier 1 opaque-box E2E tests: Policy Gateway, Dummy Tools, and Approvals Workflow."""

from __future__ import annotations

from uuid import uuid4

import pytest

from helpers.api import AgentGuardAPIClient, extract_items


def _cleanup_pending_approval(admin_api: AgentGuardAPIClient, approval_id: str | None) -> None:
    if approval_id:
        admin_api.reject(approval_id, note="E2E test cleanup")


# ---------------------------------------------------------------------------
# D. Policy Gateway & Dummy Tools (F5, F6 / R2 — T1-POL-01..07)
# ---------------------------------------------------------------------------


@pytest.mark.tier1
def test_t1_pol_01_support_agent_reads_customer_db_allowed(admin_api: AgentGuardAPIClient) -> None:
    """T1-POL-01: Support agent reading customer_db is ALLOWED and returns dummy customer data."""
    resp = admin_api.simulator_execute(
        "support_agent",
        "customer_db",
        "read",
        {"customer_id": "CUST-001"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body.get("gateway_http_status") == 200
    assert body.get("decision") == "ALLOW"
    assert body.get("tool_result") is not None
    assert body.get("request_id")


@pytest.mark.tier1
def test_t1_pol_02_support_agent_reads_finance_records_blocked(admin_api: AgentGuardAPIClient) -> None:
    """T1-POL-02: Support agent reading finance_records is BLOCKED with AI explanation and no tool_result."""
    resp = admin_api.simulator_execute(
        "support_agent",
        "finance_records",
        "read",
        {"record_id": "FIN-001"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body.get("gateway_http_status") == 403
    assert body.get("decision") == "BLOCK"
    assert body.get("tool_result") is None
    assert isinstance(body.get("ai_explanation"), str) and body["ai_explanation"].strip()


@pytest.mark.tier1
def test_t1_pol_03_finance_agent_reads_finance_allow_and_customer_block(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T1-POL-03: Finance agent reading finance_records is ALLOWED, reading customer_db is BLOCKED."""
    allow_resp = admin_api.simulator_execute(
        "finance_agent",
        "finance_records",
        "read",
        {"quarter": "Q4"},
    )
    assert allow_resp.status_code == 200
    allow_body = allow_resp.json()
    assert allow_body.get("gateway_http_status") == 200
    assert allow_body.get("decision") == "ALLOW"
    assert allow_body.get("tool_result") is not None

    block_resp = admin_api.simulator_execute(
        "finance_agent",
        "customer_db",
        "read",
        {"customer_id": "CUST-001"},
    )
    assert block_resp.status_code == 200
    block_body = block_resp.json()
    assert block_body.get("gateway_http_status") == 403
    assert block_body.get("decision") == "BLOCK"
    assert block_body.get("tool_result") is None


@pytest.mark.tier1
def test_t1_pol_04_internal_vs_external_non_sensitive_email(admin_api: AgentGuardAPIClient) -> None:
    """T1-POL-04: Internal email is ALLOWED immediately; clean external email is HELD pending approval."""
    internal_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": "team@startup.internal",
            "subject": "Daily support shift handoff",
            "body": "All routine support tickets processed.",
        },
    )
    assert internal_resp.status_code == 200
    internal_body = internal_resp.json()
    assert internal_body.get("gateway_http_status") == 200
    assert internal_body.get("decision") == "ALLOW"
    assert internal_body.get("tool_result") is not None

    approval_id: str | None = None
    try:
        external_resp = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {
                "recipient": "client@partner.example",
                "subject": "Support case update",
                "body": "Your support ticket has been updated with our resolution notes.",
            },
        )
        assert external_resp.status_code == 200
        external_body = external_resp.json()
        assert external_body.get("gateway_http_status") == 202
        assert external_body.get("decision") == "HOLD"
        approval_id = external_body.get("approval_id")
        assert approval_id
        assert external_body.get("tool_result") is None
    finally:
        _cleanup_pending_approval(admin_api, approval_id)


@pytest.mark.tier1
def test_t1_pol_05_external_email_with_sensitive_marker_blocked(admin_api: AgentGuardAPIClient) -> None:
    """T1-POL-05: External email marked sensitive is BLOCKED (overrides HOLD) with no approval created."""
    resp = admin_api.simulator_execute(
        "finance_agent",
        "email",
        "send",
        {
            "recipient": "client@partner.example",
            "subject": "Quarterly ledger summary",
            "body": "[SENSITIVE] Payroll and tax breakdown attached.",
            "contains_sensitive": True,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body.get("gateway_http_status") == 403
    assert body.get("decision") == "BLOCK"
    assert body.get("approval_id") is None
    assert body.get("tool_result") is None


@pytest.mark.tier1
def test_t1_pol_06_default_deny_unconfigured_rule(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T1-POL-06: Registered agent with no permission rule for (tool, operation) is denied by default."""
    tag = uuid4().hex[:8]
    agent_id: str | None = None
    try:
        created = admin_api.create_agent(f"NoPerm Bot {tag}", f"noperm_{tag}", "Default-deny check")
        assert created.status_code == 201
        agent_id = created.json()["agent"]["id"]
        raw_key = created.json()["raw_credential"]

        gw_resp, _ = live_api.gateway_execute(
            "customer_db",
            "read",
            {"customer_id": "CUST-001"},
            agent_key=raw_key,
        )
        assert gw_resp.status_code == 403
        gw_body = gw_resp.json()
        assert gw_body.get("decision") == "BLOCK"
        assert gw_body.get("tool_result") is None
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier1
def test_t1_pol_07_deterministic_policy_under_1s_sla(admin_api: AgentGuardAPIClient) -> None:
    """T1-POL-07: Rule-based policy evaluation completes in <1000ms across ALLOW, HOLD, and BLOCK."""
    created_approvals: list[str] = []
    scenarios = [
        ("support_agent", "customer_db", "read", {"customer_id": "CUST-001"}, "ALLOW"),
        ("support_agent", "finance_records", "read", {"record_id": "FIN-001"}, "BLOCK"),
        ("finance_agent", "finance_records", "read", {"quarter": "Q1"}, "ALLOW"),
        (
            "support_agent",
            "email",
            "send",
            {"recipient": "partner@outside.example", "subject": "SLA", "body": "Clean external ping"},
            "HOLD",
        ),
        (
            "finance_agent",
            "email",
            "send",
            {"recipient": "partner@outside.example", "subject": "SLA", "body": "[SENSITIVE] leak"},
            "BLOCK",
        ),
    ]
    try:
        for slug, tool, op, payload, expected_decision in scenarios:
            resp = admin_api.simulator_execute(slug, tool, op, payload)
            assert resp.status_code == 200
            body = resp.json()
            assert body.get("decision") == expected_decision
            if body.get("approval_id"):
                created_approvals.append(str(body["approval_id"]))
            policy_ms = float(body["policy_decision_ms"])
            assert 0.0 <= policy_ms < 1000.0
    finally:
        for aid in created_approvals:
            _cleanup_pending_approval(admin_api, aid)


# ---------------------------------------------------------------------------
# E. Approvals Workflow (F7 / R2 — T1-APP-01..06)
# ---------------------------------------------------------------------------


@pytest.mark.tier1
def test_t1_app_01_hold_creates_pending_approval(admin_api: AgentGuardAPIClient) -> None:
    """T1-APP-01: HELD external email creates a PENDING approval with frozen payload and no execution."""
    recipient = f"client-{uuid4().hex[:6]}@partner.example"
    approval_id: str | None = None
    try:
        sim_resp = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {
                "recipient": recipient,
                "subject": "Status update",
                "body": "Clean non-sensitive external message.",
            },
        )
        assert sim_resp.status_code == 200
        sim_body = sim_resp.json()
        assert sim_body.get("gateway_http_status") == 202
        assert sim_body.get("decision") == "HOLD"
        assert sim_body.get("tool_result") is None
        approval_id = str(sim_body["approval_id"])

        pending_resp = admin_api.list_approvals("PENDING")
        assert pending_resp.status_code == 200
        pending = extract_items(pending_resp.json())
        match = next((a for a in pending if str(a.get("id")) == approval_id), None)
        assert match is not None
        assert match.get("status") == "PENDING"
        frozen = match.get("payload") or match.get("request_payload") or {}
        assert recipient in str(frozen)
    finally:
        _cleanup_pending_approval(admin_api, approval_id)


@pytest.mark.tier1
def test_t1_app_02_admin_approves_and_executes_held_action(admin_api: AgentGuardAPIClient) -> None:
    """T1-APP-02: Admin approval executes the held tool payload once and anchors a chain_record."""
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": f"approve-{uuid4().hex[:6]}@partner.example",
            "subject": "Approved update",
            "body": "Clean customer status update.",
        },
    )
    assert sim_resp.status_code == 200
    approval_id = str(sim_resp.json()["approval_id"])

    app_resp = admin_api.approve(approval_id, note="Verified partner")
    assert app_resp.status_code == 200
    app_body = app_resp.json()
    assert app_body["approval"]["status"] == "APPROVED"
    assert app_body.get("tool_result") is not None
    assert app_body.get("chain_record") is not None


@pytest.mark.tier1
def test_t1_app_03_approved_item_moves_to_approved_filter(admin_api: AgentGuardAPIClient) -> None:
    """T1-APP-03: Approving a PENDING item moves it from status=PENDING to status=APPROVED."""
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": f"filter-{uuid4().hex[:6]}@partner.example",
            "subject": "Filter check",
            "body": "Clean message",
        },
    )
    assert sim_resp.status_code == 200
    approval_id = str(sim_resp.json()["approval_id"])
    assert admin_api.approve(approval_id, note="Move filter").status_code == 200

    approved_items = extract_items(admin_api.list_approvals("APPROVED").json())
    pending_items = extract_items(admin_api.list_approvals("PENDING").json())
    assert any(str(a.get("id")) == approval_id for a in approved_items)
    assert all(str(a.get("id")) != approval_id for a in pending_items)


@pytest.mark.tier1
def test_t1_app_04_admin_rejects_held_action(admin_api: AgentGuardAPIClient) -> None:
    """T1-APP-04: Rejecting a held action sets status=REJECTED without executing the tool."""
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": f"reject-{uuid4().hex[:6]}@partner.example",
            "subject": "Reject test",
            "body": "Clean message for rejection",
        },
    )
    assert sim_resp.status_code == 200
    approval_id = str(sim_resp.json()["approval_id"])

    rej_resp = admin_api.reject(approval_id, note="Unverified recipient")
    assert rej_resp.status_code == 200
    rej_body = rej_resp.json()
    assert rej_body["approval"]["status"] == "REJECTED"
    assert rej_body.get("tool_result") is None

    rejected_items = extract_items(admin_api.list_approvals("REJECTED").json())
    assert any(str(a.get("id")) == approval_id for a in rejected_items)


@pytest.mark.tier1
def test_t1_app_05_all_filter_returns_pending_and_resolved(admin_api: AgentGuardAPIClient) -> None:
    """T1-APP-05: GET /approvals?status=ALL returns PENDING, APPROVED, and REJECTED records."""
    pending_id: str | None = None
    try:
        r_pend = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {"recipient": f"all-p-{uuid4().hex[:6]}@partner.example", "body": "Pending msg"},
        )
        r_app = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {"recipient": f"all-a-{uuid4().hex[:6]}@partner.example", "body": "Approve msg"},
        )
        r_rej = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {"recipient": f"all-r-{uuid4().hex[:6]}@partner.example", "body": "Reject msg"},
        )
        pending_id = str(r_pend.json()["approval_id"])
        approved_id = str(r_app.json()["approval_id"])
        rejected_id = str(r_rej.json()["approval_id"])

        assert admin_api.approve(approved_id, note="Approved for ALL filter").status_code == 200
        assert admin_api.reject(rejected_id, note="Rejected for ALL filter").status_code == 200

        all_items = extract_items(admin_api.list_approvals("ALL").json())
        by_id = {str(item["id"]): item for item in all_items if "id" in item}
        assert by_id[pending_id]["status"] == "PENDING"
        assert by_id[approved_id]["status"] == "APPROVED"
        assert by_id[rejected_id]["status"] == "REJECTED"
    finally:
        _cleanup_pending_approval(admin_api, pending_id)


@pytest.mark.tier1
def test_t1_app_06_approval_resolution_updates_and_anchors_audit_record(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T1-APP-06: Resolving an approval updates audit visibility and anchors/verifies chain state."""
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": f"anchor-{uuid4().hex[:6]}@partner.example",
            "subject": "Anchor test",
            "body": "Clean message to anchor",
        },
    )
    assert sim_resp.status_code == 200
    sim_body = sim_resp.json()
    request_id = str(sim_body["request_id"])
    approval_id = str(sim_body["approval_id"])

    app_resp = admin_api.approve(approval_id, note="Anchor check")
    assert app_resp.status_code == 200
    chain_rec = app_resp.json().get("chain_record") or {}
    assert str(chain_rec.get("status", "")).upper() in {"PENDING", "CONFIRMED"}

    logs = extract_items(admin_api.list_audit_logs(agent="support_agent", limit=50).json())
    assert any(str(entry.get("id") or entry.get("request_id")) == request_id for entry in logs)

    ver = admin_api.wait_for_verification(request_id, record_type="REQUEST_LOG", timeout=15.0)
    assert ver.get("status") in {"VERIFIED", "CONFIRMED"}
    assert ver.get("verified") is True
