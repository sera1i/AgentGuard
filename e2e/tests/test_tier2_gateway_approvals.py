"""Tier 2 opaque-box E2E tests: Policy Gateway Boundaries and Approvals State-Machine."""

from __future__ import annotations

from uuid import uuid4

import pytest

from helpers.api import AgentGuardAPIClient, extract_items


def _cleanup_pending_approval(admin_api: AgentGuardAPIClient, approval_id: str | None) -> None:
    if approval_id:
        admin_api.reject(approval_id, note="E2E Tier 2 cleanup")


# ---------------------------------------------------------------------------
# D. Policy Gateway & Dummy Tools Boundary Cases (F6, F5 — T2-POL-01..06)
# ---------------------------------------------------------------------------


@pytest.mark.tier2
def test_t2_pol_01_email_domain_spoofing_treated_as_external(admin_api: AgentGuardAPIClient) -> None:
    """T2-POL-01: Spoofed internal-looking domains are classified external (202 HOLD), never ALLOW."""
    spoofed_recipients = [
        "attacker@startup.internal.evil.com",
        "x@notstartup.internal",
        "Support <evil@outside.com>",
    ]
    created_approvals: list[str] = []
    try:
        for recipient in spoofed_recipients:
            resp = admin_api.simulator_execute(
                "support_agent",
                "email",
                "send",
                {
                    "recipient": recipient,
                    "subject": "Domain spoofing boundary check",
                    "body": "Routine status update without sensitive content.",
                },
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body.get("gateway_http_status") == 202, (
                f"Spoofed recipient {recipient!r} must HOLD (202), got {body}"
            )
            assert body.get("decision") == "HOLD"
            assert body.get("tool_result") is None
            assert body.get("approval_id")
            created_approvals.append(str(body["approval_id"]))
    finally:
        for aid in created_approvals:
            _cleanup_pending_approval(admin_api, aid)


@pytest.mark.tier2
def test_t2_pol_02_case_insensitive_internal_domain_allowed(admin_api: AgentGuardAPIClient) -> None:
    """T2-POL-02: Uppercase internal domain (@STARTUP.INTERNAL) is classified internal and ALLOWED."""
    resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": "Ops@STARTUP.INTERNAL",
            "subject": "Internal case-insensitivity check",
            "body": "Internal shift summary.",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body.get("gateway_http_status") == 200
    assert body.get("decision") == "ALLOW"
    assert body.get("tool_result") is not None


@pytest.mark.tier2
def test_t2_pol_03_mixed_case_and_embedded_sensitive_markers_blocked(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T2-POL-03: Mixed-case and embedded sensitive markers in external emails force 403 BLOCK."""
    sensitive_payloads = [
        {
            "recipient": "partner@outside.example",
            "subject": "Weekly update",
            "body": "Please review [sensitive] account details.",
        },
        {
            "recipient": "partner@outside.example",
            "subject": "CoNfIdEnTiAl report",
            "body": "Quarterly summary attached.",
        },
        {
            "recipient": "partner@outside.example",
            "subject": "Tax form",
            "body": "Employee SSN: 123-45-6789 for verification.",
        },
        {
            "recipient": "partner@outside.example",
            "subject": "Monthly run",
            "body": "Updated payroll and salary figures for Q3.",
        },
        {
            "recipient": "partner@outside.example",
            "subject": "Flagged payload",
            "body": "Clean text body.",
            "contains_sensitive": True,
        },
    ]
    for payload in sensitive_payloads:
        resp = admin_api.simulator_execute("finance_agent", "email", "send", payload)
        assert resp.status_code == 200
        body = resp.json()
        assert body.get("gateway_http_status") == 403, f"Expected BLOCK for {payload!r}, got {body}"
        assert body.get("decision") == "BLOCK"
        assert body.get("tool_result") is None
        assert body.get("approval_id") is None


@pytest.mark.tier2
def test_t2_pol_04_sensitive_external_email_overrides_allow_rule(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T2-POL-04: Sensitive external email is forced to 403 BLOCK even when external email is ALLOW-listed."""
    tag = uuid4().hex[:8]
    agent_id: str | None = None
    try:
        created = admin_api.create_agent(
            f"Permissive Email {tag}",
            f"perm_email_{tag}",
            "Verify hard sensitive-email block invariant",
        )
        assert created.status_code == 201
        agent_id = str(created.json()["agent"]["id"])
        raw_key = str(created.json()["raw_credential"])

        perm_resp = admin_api.put_permission(agent_id, "email", "send", "external", "ALLOW")
        assert perm_resp.status_code == 200

        # Confirm clean external email follows the temporary ALLOW rule.
        clean_resp, _ = live_api.gateway_execute(
            "email",
            "send",
            {
                "recipient": "partner@outside.example",
                "subject": "Routine external notice",
                "body": "Non-sensitive status ping.",
            },
            agent_key=raw_key,
        )
        assert clean_resp.status_code == 200
        assert clean_resp.json().get("decision") == "ALLOW"

        # Sensitive external email must still be forced to 403 BLOCK.
        for sensitive_payload in (
            {
                "recipient": "partner@outside.example",
                "subject": "Sensitive export",
                "body": "Quarterly data",
                "sensitivity": "SENSITIVE",
            },
            {
                "recipient": "partner@outside.example",
                "subject": "[SENSITIVE] Payroll",
                "body": "Confidential numbers",
                "contains_sensitive": True,
            },
        ):
            sens_resp, _ = live_api.gateway_execute(
                "email",
                "send",
                sensitive_payload,
                agent_key=raw_key,
            )
            assert sens_resp.status_code == 403
            sens_body = sens_resp.json()
            assert sens_body.get("decision") == "BLOCK"
            assert sens_body.get("tool_result") is None
            assert sens_body.get("approval_id") is None
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier2
def test_t2_pol_05_missing_or_malformed_email_recipient_fails_closed(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T2-POL-05: Missing or malformed recipient on email:send fails closed (BLOCK or 422), never ALLOW/500."""
    for bad_payload in (
        {},
        {"subject": "No recipient", "body": "Orphan email"},
        {"recipient": "not-an-email", "subject": "Bad addr", "body": "Hello"},
    ):
        resp = admin_api.simulator_execute("support_agent", "email", "send", bad_payload)
        assert resp.status_code != 500
        if resp.status_code == 422:
            continue
        assert resp.status_code == 200
        body = resp.json()
        assert body.get("decision") in {"BLOCK", "HOLD"}
        assert body.get("gateway_http_status") in {403, 422, 202}
        assert body.get("tool_result") is None
        if body.get("approval_id"):
            _cleanup_pending_approval(admin_api, str(body["approval_id"]))


@pytest.mark.tier2
def test_t2_pol_06_burst_under_1s_policy_sla(admin_api: AgentGuardAPIClient) -> None:
    """T2-POL-06: 10 sequential mixed ALLOW/BLOCK/HOLD calls each decide in <1000ms."""
    requests = [
        ("support_agent", "customer_db", "read", {"customer_id": "CUST-001"}, "ALLOW"),
        ("support_agent", "finance_records", "read", {"record_id": "FIN-001"}, "BLOCK"),
        ("finance_agent", "finance_records", "read", {"quarter": "Q2"}, "ALLOW"),
        ("finance_agent", "customer_db", "read", {"customer_id": "CUST-002"}, "BLOCK"),
        (
            "support_agent",
            "email",
            "send",
            {"recipient": "ops@startup.internal", "body": "Internal burst"},
            "ALLOW",
        ),
        (
            "support_agent",
            "email",
            "send",
            {"recipient": "ext1@partner.example", "body": "External burst 1"},
            "HOLD",
        ),
        (
            "finance_agent",
            "email",
            "send",
            {"recipient": "ext2@partner.example", "body": "[SENSITIVE] Confidential burst"},
            "BLOCK",
        ),
        ("support_agent", "customer_db", "read", {"customer_id": "CUST-003"}, "ALLOW"),
        (
            "finance_agent",
            "email",
            "send",
            {"recipient": "ext3@partner.example", "body": "External burst 2"},
            "HOLD",
        ),
        ("support_agent", "finance_records", "read", {"record_id": "FIN-009"}, "BLOCK"),
    ]
    created_approvals: list[str] = []
    try:
        for slug, tool, op, payload, expected in requests:
            resp = admin_api.simulator_execute(slug, tool, op, payload)
            assert resp.status_code == 200
            body = resp.json()
            assert body.get("decision") == expected
            if body.get("approval_id"):
                created_approvals.append(str(body["approval_id"]))
            policy_ms = float(body["policy_decision_ms"])
            assert 0.0 <= policy_ms < 1000.0, f"Policy SLA exceeded: {policy_ms} ms"
    finally:
        for aid in created_approvals:
            _cleanup_pending_approval(admin_api, aid)


# ---------------------------------------------------------------------------
# E. Approvals Workflow Boundary Cases (F7 — T2-APP-01..05)
# ---------------------------------------------------------------------------


@pytest.mark.tier2
def test_t2_app_01_double_approval_returns_409(admin_api: AgentGuardAPIClient) -> None:
    """T2-APP-01: Second approve on an already-approved item returns 409 Conflict."""
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": f"double-app-{uuid4().hex[:6]}@partner.example",
            "subject": "Double approve check",
            "body": "Clean message executed once.",
        },
    )
    assert sim_resp.status_code == 200
    approval_id = str(sim_resp.json()["approval_id"])

    first = admin_api.approve(approval_id, note="First approval")
    assert first.status_code == 200
    first_body = first.json()
    assert first_body["approval"]["status"] == "APPROVED"
    assert first_body.get("tool_result") is not None

    second = admin_api.approve(approval_id, note="Duplicate approval")
    assert second.status_code == 409


@pytest.mark.tier2
def test_t2_app_02_reject_after_approve_returns_409(admin_api: AgentGuardAPIClient) -> None:
    """T2-APP-02: Rejecting an already-approved item returns 409 and preserves APPROVED status."""
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": f"rej-after-app-{uuid4().hex[:6]}@partner.example",
            "subject": "Reject after approve check",
            "body": "Clean message",
        },
    )
    assert sim_resp.status_code == 200
    approval_id = str(sim_resp.json()["approval_id"])

    assert admin_api.approve(approval_id, note="Approved first").status_code == 200
    rej = admin_api.reject(approval_id, note="Late rejection")
    assert rej.status_code == 409

    approved = extract_items(admin_api.list_approvals("APPROVED").json())
    assert any(str(item.get("id")) == approval_id and item.get("status") == "APPROVED" for item in approved)


@pytest.mark.tier2
def test_t2_app_03_approve_after_reject_and_double_reject_return_409(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T2-APP-03: Approving or re-rejecting a REJECTED item returns 409 and never executes tool."""
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": f"double-rej-{uuid4().hex[:6]}@partner.example",
            "subject": "Double reject check",
            "body": "Clean message that must never send.",
        },
    )
    assert sim_resp.status_code == 200
    approval_id = str(sim_resp.json()["approval_id"])

    first_rej = admin_api.reject(approval_id, note="Rejected first")
    assert first_rej.status_code == 200
    assert first_rej.json()["approval"]["status"] == "REJECTED"
    assert first_rej.json().get("tool_result") is None

    assert admin_api.approve(approval_id, note="Illegal approve after reject").status_code == 409
    assert admin_api.reject(approval_id, note="Duplicate reject").status_code == 409

    rejected = extract_items(admin_api.list_approvals("REJECTED").json())
    assert any(str(item.get("id")) == approval_id and item.get("status") == "REJECTED" for item in rejected)


@pytest.mark.tier2
def test_t2_app_04_unknown_approval_id_returns_404(admin_api: AgentGuardAPIClient) -> None:
    """T2-APP-04: Approve/reject on nonexistent approval UUID returns 404."""
    missing_id = "00000000-0000-0000-0000-000000000000"
    assert admin_api.approve(missing_id, note="Missing").status_code == 404
    assert admin_api.reject(missing_id, note="Missing").status_code == 404


@pytest.mark.tier2
def test_t2_app_05_empty_note_optional_and_filter_envelopes_valid(
    admin_api: AgentGuardAPIClient,
) -> None:
    """T2-APP-05: Approving with empty JSON {} succeeds and status filters return valid list envelopes."""
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": f"empty-note-{uuid4().hex[:6]}@partner.example",
            "subject": "Optional note check",
            "body": "Clean message",
        },
    )
    assert sim_resp.status_code == 200
    approval_id = str(sim_resp.json()["approval_id"])

    app_resp = admin_api.approve(approval_id, note=None)
    assert app_resp.status_code == 200
    assert app_resp.json()["approval"]["status"] == "APPROVED"

    for status_filter in ("PENDING", "APPROVED", "REJECTED", "ALL"):
        list_resp = admin_api.list_approvals(status_filter)
        assert list_resp.status_code == 200
        items = extract_items(list_resp.json())
        assert isinstance(items, list)
        if status_filter == "PENDING":
            assert all(str(item.get("id")) != approval_id for item in items)
        elif status_filter == "APPROVED":
            assert any(str(item.get("id")) == approval_id for item in items)
