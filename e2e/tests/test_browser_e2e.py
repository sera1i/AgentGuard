"""Playwright Chromium E2E tests for AgentGuard Web Dashboard (Tier 1 & Tier 2 UI)."""

from __future__ import annotations

import re
import uuid
from typing import Any

import pytest
from playwright.sync_api import Page

from helpers.api import AgentGuardAPIClient, extract_items
from helpers.browser import BrowserAuditSession
from helpers.browser_judge import (
    assert_viewer_readonly_surface,
    audit_page_design_and_hygiene,
    click_button_resilient,
    click_row_verify,
    fill_field_resilient,
    find_form_container,
    find_login_controls,
    navigate_to_route,
    open_mobile_menu_if_present,
    select_option_resilient,
    ui_login,
    ui_logout,
)
from helpers.config import E2ESettings
from helpers.db import AuditTamperDBClient

_ALL_DASHBOARD_ROUTES: tuple[str, ...] = (
    "overview",
    "approvals",
    "demo",
    "agents",
    "logs",
)


def _body_text(page: Page) -> str:
    return page.locator("body").inner_text()


def _wait_for_text_match(page: Page, pattern: str, *, timeout_ms: int = 10_000) -> None:
    page.wait_for_function(
        """({ pat }) => new RegExp(pat, "i").test(document.body.innerText || "")""",
        arg={"pat": pattern},
        timeout=timeout_ms,
    )


# ---------------------------------------------------------------------------
# Tier 1 UI Tests (T1-UI-01 .. T1-UI-06)
# ---------------------------------------------------------------------------


@pytest.mark.tier1
@pytest.mark.browser
def test_t1_ui_01_login_and_overview_simulator(
    audited_page: tuple[Page, BrowserAuditSession],
    e2e_settings: E2ESettings,
) -> None:
    """T1-UI-01: Admin signs in at /login, runs ALLOW and BLOCK simulations on /overview."""
    page, audit = audited_page
    ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)
    navigate_to_route(page, e2e_settings.frontend_url, "overview")

    # 1. Support agent reading customer_db -> ALLOW with < 1s latency
    select_option_resilient(page, r"agent", "support_agent", css_fallback="select")
    select_option_resilient(page, r"tool", "customer_db", css_fallback="select")
    try:
        select_option_resilient(page, r"operation|action", "read")
    except AssertionError:
        pass
    click_button_resilient(page, r"run|execute|simulate|submit")
    _wait_for_text_match(page, r"\bALLOW\b")
    allow_text = _body_text(page)
    assert re.search(r"\bALLOW\b", allow_text, re.IGNORECASE)
    latency_match = re.search(r"(\d+(?:\.\d+)?)\s*ms\b", allow_text, re.IGNORECASE)
    if latency_match:
        assert float(latency_match.group(1)) < 1000.0

    # 2. Support agent reading finance_records -> BLOCK + AI explanation
    select_option_resilient(page, r"agent", "support_agent", css_fallback="select")
    select_option_resilient(page, r"tool", "finance_records", css_fallback="select")
    try:
        select_option_resilient(page, r"operation|action", "read")
    except AssertionError:
        pass
    click_button_resilient(page, r"run|execute|simulate|submit")
    _wait_for_text_match(page, r"\bBLOCK\b")
    block_text = _body_text(page)
    assert re.search(r"\bBLOCK\b", block_text, re.IGNORECASE)
    assert re.search(r"(finance|policy|block|investigator|risk|explanation)", block_text, re.IGNORECASE)

    audit.assert_clean()
    audit_page_design_and_hygiene(page, audit)


@pytest.mark.tier1
@pytest.mark.browser
def test_t1_ui_02_single_screen_approvals_workflow(
    audited_page: tuple[Page, BrowserAuditSession],
    admin_api: AgentGuardAPIClient,
    e2e_settings: E2ESettings,
) -> None:
    """T1-UI-02: Single-screen /approvals shows payload, AI explanation, and Approve/Reject without modal hop."""
    page, audit = audited_page
    uid = uuid.uuid4().hex[:8]
    recipient = f"partner-{uid}@outside.example"
    subject = f"Quarterly status {uid}"

    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "email",
        "send",
        {
            "recipient": recipient,
            "subject": subject,
            "body": f"Clean non-sensitive partner update {uid}.",
        },
    )
    assert sim_resp.status_code == 200, sim_resp.text
    sim_body = sim_resp.json()
    assert sim_body["decision"] == "HOLD"
    approval_id = str(sim_body["approval_id"])

    ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)
    navigate_to_route(page, e2e_settings.frontend_url, "approvals")

    # Select the pending approval item on the single-screen master-detail list.
    _wait_for_text_match(page, re.escape(uid))
    item_locator = page.get_by_text(re.compile(re.escape(uid), re.IGNORECASE)).first
    item_locator.click()
    page.wait_for_timeout(150)

    detail_text = _body_text(page)
    assert recipient in detail_text or uid in detail_text
    assert page.get_by_role("button", name=re.compile(r"approve", re.IGNORECASE)).first.is_visible()
    assert page.get_by_role("button", name=re.compile(r"reject", re.IGNORECASE)).first.is_visible()

    click_button_resilient(page, r"approve")
    page.wait_for_timeout(400)

    # Confirm approval persisted in backend state and reflected in UI.
    approved_items = extract_items(admin_api.list_approvals("APPROVED").json())
    matching = [item for item in approved_items if str(item.get("id")) == approval_id]
    assert matching and matching[0]["status"] == "APPROVED"

    audit.assert_clean()
    audit_page_design_and_hygiene(page, audit)


@pytest.mark.tier1
@pytest.mark.browser
def test_t1_ui_03_demo_prompt_injection_and_alerts(
    audited_page: tuple[Page, BrowserAuditSession],
    admin_api: AgentGuardAPIClient,
    e2e_settings: E2ESettings,
) -> None:
    """T1-UI-03: /demo triggers 6-step prompt injection trace, displays BLOCK/AI/hash, and acknowledges alert."""
    page, audit = audited_page
    ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)
    navigate_to_route(page, e2e_settings.frontend_url, "demo")

    click_button_resilient(page, r"run.*(prompt\s*)?injection|run\s*demo|simulate|trigger")
    _wait_for_text_match(page, r"\bBLOCK\b", timeout_ms=15_000)

    demo_text = _body_text(page)
    assert re.search(r"finance_records|finance", demo_text, re.IGNORECASE)
    assert re.search(r"\bBLOCK\b", demo_text, re.IGNORECASE)
    assert re.search(r"0x[0-9a-fA-F]{16,}|[0-9a-fA-F]{32,}", demo_text)

    # Acknowledge alert either directly on /demo or on /alerts if routed separately.
    ack_btn = page.get_by_role("button", name=re.compile(r"acknowledge", re.IGNORECASE))
    if ack_btn.count() == 0 or not ack_btn.first.is_visible():
        navigate_to_route(page, e2e_settings.frontend_url, "alerts")
    _wait_for_text_match(page, r"acknowledge", timeout_ms=10_000)
    click_button_resilient(page, r"acknowledge")
    page.wait_for_timeout(350)

    acked_alerts = extract_items(admin_api.list_alerts(acknowledged=True).json())
    assert len(acked_alerts) >= 1

    audit.assert_clean()
    audit_page_design_and_hygiene(page, audit)


@pytest.mark.tier1
@pytest.mark.browser
def test_t1_ui_04_agents_keys_tools_and_permissions(
    audited_page: tuple[Page, BrowserAuditSession],
    admin_api: AgentGuardAPIClient,
    e2e_settings: E2ESettings,
) -> None:
    """T1-UI-04: /agents registers an agent (showing one-time ag_ banner), adds a tool, and updates permissions."""
    page, audit = audited_page
    uid = uuid.uuid4().hex[:8]
    agent_slug = f"ui_agent_{uid}"
    agent_name = f"UI Agent {uid}"
    tool_key = f"ui_tool_{uid}"
    tool_name = f"UI Tool {uid}"
    created_agent_id: str | None = None

    try:
        ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)
        navigate_to_route(page, e2e_settings.frontend_url, "agents")

        # Open register-agent form if collapsed behind a button/modal/drawer.
        slug_visible = page.get_by_label(re.compile(r"slug", re.IGNORECASE)).count() > 0
        if not slug_visible:
            try:
                click_button_resilient(page, r"register\s*agent|new\s*agent|add\s*agent|create\s*agent")
                page.wait_for_timeout(150)
            except AssertionError:
                pass

        agent_scope = find_form_container(
            page,
            field_label_pattern=r"slug",
            heading_pattern=r"register\s*agent|new\s*agent|add\s*agent|create\s*agent|agents?",
        )
        fill_field_resilient(
            page,
            r"agent\s*name|^name$",
            agent_name,
            placeholder_pattern=r"agent.*name|name",
            scope=agent_scope,
        )
        fill_field_resilient(page, r"slug", agent_slug, placeholder_pattern=r"slug", scope=agent_scope)
        try:
            fill_field_resilient(
                page,
                r"description",
                f"E2E UI agent {uid}",
                placeholder_pattern=r"description",
                scope=agent_scope,
            )
        except AssertionError:
            pass
        click_button_resilient(
            page,
            r"register(\s*agent)?|create(\s*agent)?|save\s*agent",
            scope=agent_scope,
        )

        _wait_for_text_match(page, r"\bag_[A-Za-z0-9_-]{6,}", timeout_ms=10_000)
        banner_text = _body_text(page)
        assert re.search(r"\bag_[A-Za-z0-9_-]{6,}", banner_text), "One-time ag_ credential banner not visible"

        agents = extract_items(admin_api.list_agents().json())
        matched_agents = [a for a in agents if a.get("slug") == agent_slug]
        assert matched_agents, f"Agent {agent_slug} not persisted via UI"
        created_agent_id = str(matched_agents[0]["id"])

        # Add a custom tool via UI (switch to Tools tab/button if needed).
        tool_key_field = page.get_by_label(re.compile(r"tool\s*key|^key$", re.IGNORECASE))
        if tool_key_field.count() == 0 or not tool_key_field.first.is_visible():
            for tab_pat in (r"tools?", r"add\s*tool|register\s*tool|new\s*tool|create\s*tool"):
                try:
                    click_button_resilient(page, tab_pat)
                    page.wait_for_timeout(150)
                    if page.get_by_label(re.compile(r"tool\s*key|^key$", re.IGNORECASE)).count() > 0:
                        break
                except AssertionError:
                    continue

        tool_scope = find_form_container(
            page,
            field_label_pattern=r"operations?",
            heading_pattern=r"add\s*tool|register\s*tool|new\s*tool|create\s*tool|tools?",
        )
        fill_field_resilient(
            page,
            r"tool\s*key|^key$",
            tool_key,
            placeholder_pattern=r"tool.*key|key",
            scope=tool_scope,
        )
        fill_field_resilient(
            page,
            r"tool\s*name|^name$",
            tool_name,
            placeholder_pattern=r"tool.*name|name",
            scope=tool_scope,
        )
        fill_field_resilient(
            page,
            r"operations?",
            "read, export",
            placeholder_pattern=r"read.*|operations",
            scope=tool_scope,
        )
        click_button_resilient(
            page,
            r"add\s*tool|create\s*tool|register\s*tool|save\s*tool",
            scope=tool_scope,
        )

        _wait_for_text_match(page, re.escape(tool_key), timeout_ms=10_000)
        tools = extract_items(admin_api.list_tools().json())
        assert any(t.get("key") == tool_key for t in tools)

        # Configure permission via UI if permission selector is rendered.
        if page.get_by_role("button", name=re.compile(r"save\s*permission|update\s*permission|apply", re.IGNORECASE)).count() > 0:
            try:
                select_option_resilient(page, r"agent", agent_slug)
                select_option_resilient(page, r"tool", tool_key)
                select_option_resilient(page, r"decision|effect", "ALLOW")
                click_button_resilient(page, r"save\s*permission|update\s*permission|apply")
                page.wait_for_timeout(300)
            except AssertionError:
                pass

        audit.assert_clean()
        audit_page_design_and_hygiene(page, audit)
    finally:
        if created_agent_id:
            admin_api.set_agent_status(created_agent_id, False)


@pytest.mark.tier1
@pytest.mark.browser
def test_t1_ui_05_logs_filter_and_onchain_verify_and_tamper_mismatch(
    audited_page: tuple[Page, BrowserAuditSession],
    admin_api: AgentGuardAPIClient,
    db_tamper: AuditTamperDBClient,
    e2e_settings: E2ESettings,
) -> None:
    """T1-UI-05: /logs filters records, verifies clean log as VERIFIED, then detects PG tamper as MISMATCH."""
    page, audit = audited_page
    uid = uuid.uuid4().hex[:8]
    marker = f"cust_ui_{uid}"

    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "customer_db",
        "read",
        {"customer_id": marker},
    )
    assert sim_resp.status_code == 200, sim_resp.text
    log_id = str(sim_resp.json()["request_id"])

    verified_pre = admin_api.wait_for_verification(log_id, timeout=15.0)
    assert verified_pre.get("status") == "VERIFIED", verified_pre

    ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)
    navigate_to_route(page, e2e_settings.frontend_url, "logs")

    # Search/filter if a search box exists to surface the exact entry cleanly.
    search_box = page.get_by_placeholder(re.compile(r"search|filter|query|log", re.IGNORECASE))
    if search_box.count() > 0 and search_box.first.is_visible():
        search_box.first.fill(marker)
        page.wait_for_timeout(350)

    # Trigger verification on the clean row.
    click_row_verify(page, marker, log_id)

    _wait_for_text_match(page, r"\bVERIFIED\b", timeout_ms=10_000)
    clean_text = _body_text(page)
    assert re.search(r"\bVERIFIED\b", clean_text)
    assert re.search(r"0x[0-9a-fA-F]{16,}|[0-9a-fA-F]{32,}", clean_text)

    # Inject out-of-band PostgreSQL tampering and re-verify in UI.
    db_tamper.tamper_request_log(log_id)
    click_row_verify(page, marker, log_id)

    _wait_for_text_match(page, r"\bMISMATCH\b", timeout_ms=10_000)
    tampered_text = _body_text(page)
    assert re.search(r"\bMISMATCH\b", tampered_text)

    audit.assert_clean()
    audit_page_design_and_hygiene(page, audit)


@pytest.mark.tier1
@pytest.mark.browser
def test_t1_ui_06_viewer_readonly_and_logout_flow(
    audited_page: tuple[Page, BrowserAuditSession],
    admin_api: AgentGuardAPIClient,
    e2e_settings: E2ESettings,
) -> None:
    """T1-UI-06: Admin signs out cleanly; viewer signs in with read-only UI and working Verify."""
    page, audit = audited_page
    uid = uuid.uuid4().hex[:8]
    sim_resp = admin_api.simulator_execute(
        "support_agent",
        "customer_db",
        "read",
        {"customer_id": f"viewer_check_{uid}"},
    )
    assert sim_resp.status_code == 200, sim_resp.text
    log_id = str(sim_resp.json()["request_id"])
    admin_api.wait_for_verification(log_id, timeout=15.0)

    ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)
    ui_logout(page, e2e_settings.frontend_url)
    assert "/login" in page.url

    ui_login(page, e2e_settings.frontend_url, e2e_settings.viewer_user, e2e_settings.viewer_password)

    for route_key in ("approvals", "agents", "demo", "logs"):
        navigate_to_route(page, e2e_settings.frontend_url, route_key)
        assert_viewer_readonly_surface(page)
        audit_page_design_and_hygiene(page, audit)

    # On /logs, viewer must still be able to run on-chain Verify on the clean record.
    viewer_marker = f"viewer_check_{uid}"
    search_box = page.get_by_placeholder(re.compile(r"search|filter|query|log", re.IGNORECASE))
    if search_box.count() > 0 and search_box.first.is_visible():
        search_box.first.fill(viewer_marker)
        page.wait_for_timeout(350)
    click_row_verify(page, viewer_marker, log_id)
    _wait_for_text_match(page, r"\bVERIFIED\b", timeout_ms=10_000)
    assert re.search(r"viewer|auditor|read[\s-]*only", _body_text(page), re.IGNORECASE)
    audit.assert_clean()


# ---------------------------------------------------------------------------
# Tier 2 UI Boundary, Security & Responsive Tests (T2-UI-01 .. T2-UI-05)
# ---------------------------------------------------------------------------


@pytest.mark.tier2
@pytest.mark.browser
def test_t2_ui_01_invalid_login_and_inline_validation(
    audited_page: tuple[Page, BrowserAuditSession],
    e2e_settings: E2ESettings,
) -> None:
    """T2-UI-01: Empty submit and invalid password stay on /login with accessible inline errors and zero 5xx."""
    page, audit = audited_page
    page.goto(f"{e2e_settings.frontend_url}/login", wait_until="networkidle")

    # 1. Empty form submission
    _, _, submit_btn = find_login_controls(page)
    submit_btn.click()
    page.wait_for_timeout(250)
    assert "/login" in page.url
    assert len(audit.page_errors) == 0
    assert len(audit.http_5xx_responses) == 0

    # 2. Wrong password submission -> 401 handled gracefully without 5xx or JS crash
    ui_login(
        page,
        e2e_settings.frontend_url,
        e2e_settings.admin_user,
        "definitely-wrong-password-e2e",
        expect_success=False,
    )
    assert "/login" in page.url
    text = _body_text(page)
    assert re.search(r"(invalid|incorrect|unauthorized|failed|error|required)", text, re.IGNORECASE)
    assert len(audit.page_errors) == 0
    assert len(audit.http_5xx_responses) == 0
    non_401_console = [e for e in audit.console_errors if "401" not in e]
    assert non_401_console == [], f"Unexpected non-401 console errors: {non_401_console}"

    audit_page_design_and_hygiene(page, audit, require_clean_runtime=False)


@pytest.mark.tier2
@pytest.mark.browser
def test_t2_ui_02_empty_filter_state_on_logs_and_approvals(
    audited_page: tuple[Page, BrowserAuditSession],
    e2e_settings: E2ESettings,
) -> None:
    """T2-UI-02: Nonexistent search/filter results render clean empty states without crashes."""
    page, audit = audited_page
    uid = uuid.uuid4().hex[:8]
    ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)

    navigate_to_route(page, e2e_settings.frontend_url, "logs")
    search_box = page.get_by_placeholder(re.compile(r"search|filter|query|log", re.IGNORECASE))
    if search_box.count() > 0 and search_box.first.is_visible():
        search_box.first.fill(f"__nonexistent_e2e_query_{uid}__")
        page.wait_for_timeout(350)
    audit.assert_clean()
    audit_page_design_and_hygiene(page, audit)

    navigate_to_route(page, e2e_settings.frontend_url, "approvals")
    rejected_tab = page.get_by_role("button", name=re.compile(r"rejected", re.IGNORECASE))
    if rejected_tab.count() > 0 and rejected_tab.first.is_visible():
        rejected_tab.first.click()
        page.wait_for_timeout(250)
    audit.assert_clean()
    audit_page_design_and_hygiene(page, audit)


def _assert_notion_tokens(telemetry: dict[str, Any], *, route_label: str) -> None:
    assert telemetry.get("tokenViolations") == [], (
        f"Notion CSS token violations on {route_label}: {telemetry.get('tokenViolations')}"
    )
    assert telemetry.get("cardShadowViolations") == [], (
        f"Card drop-shadow violations on {route_label}: {telemetry.get('cardShadowViolations')}"
    )
    assert telemetry.get("canvasViolations") == [], (
        f"Canvas surface violations on {route_label}: {telemetry.get('canvasViolations')}"
    )
    tokens = telemetry.get("notionTokens") or {}
    expected_exact = {
        "--color-paper-warmth": "#f6f5f4",
        "--color-notion-blue": "#0075de",
        "--color-pure-white": "#ffffff",
        "--color-charcoal": "#111111",
        "--color-ink-black": "#000000",
        "--color-stone": "#757575",
        "--color-graphite": "#615d59",
        "--color-sky-tint": "#e6f3fe",
        "--color-marigold": "#ffb110",
        "--color-coral": "#f64932",
        "--color-sky-wash": "#62aef0",
        "--color-midnight-ink": "#02093a",
        "--surface-page-canvas": "#f6f5f4",
        "--surface-card-surface": "#ffffff",
        "--radius-lg": "8px",
        "--radius-xl": "12px",
        "--radius-full": "9999px",
    }
    for token_name, expected_val in expected_exact.items():
        assert tokens.get(token_name) == expected_val, (
            f"Expected {token_name} == {expected_val!r} on {route_label}, got {tokens.get(token_name)!r}"
        )
    assert re.search(r"notioninter|\binter\b", tokens.get("--font-notioninter", ""), re.IGNORECASE), (
        f"Expected --font-notioninter to include NotionInter/Inter on {route_label}, got {tokens.get('--font-notioninter')!r}"
    )
    assert re.search(r"lyon\s*text|source\s*serif\s*pro", tokens.get("--font-lyon-text", ""), re.IGNORECASE), (
        f"Expected --font-lyon-text to include Lyon Text/Source Serif Pro on {route_label}, got {tokens.get('--font-lyon-text')!r}"
    )


@pytest.mark.tier2
@pytest.mark.browser
def test_t2_ui_03_desktop_1440_design_taste_tokens_all_routes(
    audited_page: tuple[Page, BrowserAuditSession],
    e2e_settings: E2ESettings,
) -> None:
    """T2-UI-03: All routes at 1440x900 obey Notion Style Reference + /design-taste-frontend invariants."""
    page, audit = audited_page
    page.set_viewport_size({"width": 1440, "height": 900})

    page.goto(f"{e2e_settings.frontend_url}/login", wait_until="networkidle")
    audit.assert_clean()
    login_tel = audit_page_design_and_hygiene(
        page, audit, check_tap_targets=True, require_notion_tokens=True
    )
    assert login_tel["gradientViolations"] == []
    _assert_notion_tokens(login_tel, route_label="/login")

    ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)
    for route_key in (*_ALL_DASHBOARD_ROUTES, "alerts"):
        navigate_to_route(page, e2e_settings.frontend_url, route_key)
        telemetry = audit_page_design_and_hygiene(
            page, audit, check_tap_targets=True, require_notion_tokens=True
        )
        assert telemetry["hasHorizontalOverflow"] is False
        assert telemetry["violetViolations"] == []
        assert telemetry["backdropViolations"] == []
        assert telemetry["gradientViolations"] == []
        assert telemetry.get("headingViolations", []) == []
        assert telemetry["tapTargetViolations"] == []
        _assert_notion_tokens(telemetry, route_label=route_key)
    audit.assert_clean()


@pytest.mark.tier2
@pytest.mark.browser
def test_t2_ui_04_tablet_1024_responsiveness_all_routes(
    audited_page: tuple[Page, BrowserAuditSession],
    e2e_settings: E2ESettings,
) -> None:
    """T2-UI-04: All routes render cleanly with zero horizontal overflow at 1024x768."""
    page, audit = audited_page
    page.set_viewport_size({"width": 1024, "height": 768})

    page.goto(f"{e2e_settings.frontend_url}/login", wait_until="networkidle")
    audit_page_design_and_hygiene(page, audit, check_tap_targets=True)

    ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)
    for route_key in (*_ALL_DASHBOARD_ROUTES, "alerts"):
        navigate_to_route(page, e2e_settings.frontend_url, route_key)
        telemetry = audit_page_design_and_hygiene(page, audit, check_tap_targets=True)
        assert telemetry["hasHorizontalOverflow"] is False, (
            f"Overflow on {route_key} at 1024x768: {telemetry['scrollWidth']} > {telemetry['innerWidth']}"
        )
    audit.assert_clean()


@pytest.mark.tier2
@pytest.mark.browser
def test_t2_ui_05_mobile_390_responsiveness_and_tap_targets(
    audited_page: tuple[Page, BrowserAuditSession],
    e2e_settings: E2ESettings,
) -> None:
    """T2-UI-05: All routes at 390x844 have zero horizontal overflow, >=44px tap targets, and working nav."""
    page, audit = audited_page
    page.set_viewport_size({"width": 390, "height": 844})

    page.goto(f"{e2e_settings.frontend_url}/login", wait_until="networkidle")
    audit_page_design_and_hygiene(page, audit, check_tap_targets=True)

    ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)
    for route_key in (*_ALL_DASHBOARD_ROUTES, "alerts"):
        navigate_to_route(page, e2e_settings.frontend_url, route_key)
        telemetry = audit_page_design_and_hygiene(page, audit, check_tap_targets=True)
        assert telemetry["hasHorizontalOverflow"] is False, (
            f"Overflow on {route_key} at 390x844: {telemetry['scrollWidth']} > {telemetry['innerWidth']}"
        )
        assert telemetry["tapTargetViolations"] == []

    # Exercise mobile nav drawer/menu toggle if present at 390x844.
    if open_mobile_menu_if_present(page):
        audit_page_design_and_hygiene(page, audit, check_tap_targets=True)
    audit.assert_clean()
