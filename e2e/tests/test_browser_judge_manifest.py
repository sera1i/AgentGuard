"""Captures the 15-screenshot Visual Judge manifest and 5-axis rubric input for M5."""

from __future__ import annotations

import json
import re
import uuid

import pytest
from playwright.sync_api import Page

from helpers.api import AgentGuardAPIClient, extract_items
from helpers.browser import BrowserAuditSession
from helpers.browser_judge import (
    EXPECTED_SCREENSHOT_SPECS,
    JUDGE_AXES,
    JudgeManifestBuilder,
    assert_viewer_readonly_surface,
    click_button_resilient,
    click_row_verify,
    fill_field_resilient,
    find_form_container,
    navigate_to_route,
    select_option_resilient,
    ui_login,
    ui_logout,
)
from helpers.config import E2ESettings
from helpers.db import AuditTamperDBClient


def _wait_for_text(page: Page, pattern: str, *, timeout_ms: int = 12_000) -> None:
    page.wait_for_function(
        """({ pat }) => new RegExp(pat, "i").test(document.body.innerText || "")""",
        arg={"pat": pattern},
        timeout=timeout_ms,
    )


@pytest.mark.browser
def test_capture_visual_judge_15_screenshot_manifest(
    audited_page: tuple[Page, BrowserAuditSession],
    admin_api: AgentGuardAPIClient,
    db_tamper: AuditTamperDBClient,
    e2e_settings: E2ESettings,
) -> None:
    """Capture all 15 multi-viewport screenshots + `manifest.json` + `judge_rubric_input.md`."""
    page, audit = audited_page
    uid = uuid.uuid4().hex[:8]
    created_agent_id: str | None = None
    hold_approval_id: str | None = None

    manifest = JudgeManifestBuilder(
        output_dir=e2e_settings.screenshot_dir,
        frontend_url=e2e_settings.frontend_url,
    )

    try:
        # 1-2. /login (1440x900, 390x844)
        page.goto(f"{e2e_settings.frontend_url}/login", wait_until="networkidle")
        manifest.capture_shot(
            page,
            audit,
            filename="01_login_1440.png",
            route="/login",
            role="anonymous",
            viewport=(1440, 900),
            description="Desktop sign-in surface at 1440x900.",
        )
        manifest.capture_shot(
            page,
            audit,
            filename="01_login_390.png",
            route="/login",
            role="anonymous",
            viewport=(390, 844),
            description="Mobile sign-in surface at 390x844 with full-width controls.",
        )

        # Sign in as Admin at desktop size and prepare clean domain state.
        page.set_viewport_size({"width": 1440, "height": 900})
        ui_login(page, e2e_settings.frontend_url, e2e_settings.admin_user, e2e_settings.admin_password)

        # 3-5. /overview with live simulator result (1440x900, 1024x768, 390x844)
        navigate_to_route(page, e2e_settings.frontend_url, "overview")
        select_option_resilient(page, r"agent", "support_agent", css_fallback="select")
        select_option_resilient(page, r"tool", "finance_records", css_fallback="select")
        try:
            select_option_resilient(page, r"operation|action", "read")
        except AssertionError:
            pass
        click_button_resilient(page, r"run|execute|simulate|submit")
        _wait_for_text(page, r"\bBLOCK\b")

        manifest.capture_shot(
            page,
            audit,
            filename="02_overview_admin_1440.png",
            route="/overview",
            role="admin",
            viewport=(1440, 900),
            description="Admin overview with live simulator decision, <1s latency, and AI explanation at 1440x900.",
        )
        manifest.capture_shot(
            page,
            audit,
            filename="02_overview_admin_1024.png",
            route="/overview",
            role="admin",
            viewport=(1024, 768),
            description="Admin overview layout at 1024x768 laptop/tablet width.",
        )
        manifest.capture_shot(
            page,
            audit,
            filename="02_overview_admin_390.png",
            route="/overview",
            role="admin",
            viewport=(390, 844),
            description="Admin overview layout at 390x844 mobile width.",
        )

        # 6-7. /approvals master-detail with a real PENDING hold (1440x900, 390x844)
        hold_resp = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {
                "recipient": f"judge-{uid}@outside.example",
                "subject": f"Customer Follow-up {uid}",
                "body": f"Clean partner status update for showcase {uid}.",
            },
        )
        assert hold_resp.status_code == 200, hold_resp.text
        hold_body = hold_resp.json()
        assert hold_body["decision"] == "HOLD"
        hold_approval_id = str(hold_body["approval_id"])

        page.set_viewport_size({"width": 1440, "height": 900})
        navigate_to_route(page, e2e_settings.frontend_url, "approvals")
        _wait_for_text(page, re.escape(uid))
        page.get_by_text(re.compile(re.escape(uid), re.IGNORECASE)).first.click()
        page.wait_for_timeout(150)

        manifest.capture_shot(
            page,
            audit,
            filename="03_approvals_pending_detail_1440.png",
            route="/approvals",
            role="admin",
            viewport=(1440, 900),
            description="Single-screen master-detail approvals view with selected PENDING payload and AI explanation.",
        )
        manifest.capture_shot(
            page,
            audit,
            filename="03_approvals_pending_390.png",
            route="/approvals",
            role="admin",
            viewport=(390, 844),
            description="Approvals view stacked cleanly at 390x844 mobile width.",
        )

        # 8-9. /demo prompt injection & /alerts (or /demo alerts) (1440x900, 1024x768)
        page.set_viewport_size({"width": 1440, "height": 900})
        navigate_to_route(page, e2e_settings.frontend_url, "demo")
        click_button_resilient(page, r"run.*(prompt\s*)?injection|run\s*demo|simulate|trigger")
        _wait_for_text(page, r"\bBLOCK\b", timeout_ms=15_000)

        manifest.capture_shot(
            page,
            audit,
            filename="04_demo_prompt_injection_1440.png",
            route="/demo",
            role="admin",
            viewport=(1440, 900),
            description="Prompt injection 6-step causal trace showing BLOCK decision, AI analysis, and hash.",
        )

        alerts_url = navigate_to_route(page, e2e_settings.frontend_url, "alerts")
        manifest.capture_shot(
            page,
            audit,
            filename="04_demo_alerts_1024.png",
            route="/alerts" if "/alerts" in alerts_url else "/demo",
            role="admin",
            viewport=(1024, 768),
            description="Administrator security alerts surface (/alerts or /demo) at 1024x768.",
        )

        # 10-11. /agents with permissions matrix & one-time ag_ key banner (1440x900, 390x844)
        page.set_viewport_size({"width": 1440, "height": 900})
        navigate_to_route(page, e2e_settings.frontend_url, "agents")
        if page.get_by_label(re.compile(r"slug", re.IGNORECASE)).count() == 0:
            try:
                click_button_resilient(page, r"register\s*agent|new\s*agent|add\s*agent|create\s*agent")
                page.wait_for_timeout(150)
            except AssertionError:
                pass

        agent_slug = f"judge_bot_{uid}"
        agent_scope = find_form_container(
            page,
            field_label_pattern=r"slug",
            heading_pattern=r"register\s*agent|new\s*agent|add\s*agent|create\s*agent|agents?",
        )
        fill_field_resilient(
            page,
            r"agent\s*name|^name$",
            f"Judge Bot {uid}",
            placeholder_pattern=r"agent.*name|name",
            scope=agent_scope,
        )
        fill_field_resilient(page, r"slug", agent_slug, placeholder_pattern=r"slug", scope=agent_scope)
        try:
            fill_field_resilient(
                page,
                r"description",
                "Showcase agent for visual judge",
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
        _wait_for_text(page, r"\bag_[A-Za-z0-9_-]{6,}")

        matched_agents = [a for a in extract_items(admin_api.list_agents().json()) if a.get("slug") == agent_slug]
        if matched_agents:
            created_agent_id = str(matched_agents[0]["id"])

        manifest.capture_shot(
            page,
            audit,
            filename="05_agents_permissions_key_banner_1440.png",
            route="/agents",
            role="admin",
            viewport=(1440, 900),
            description="Agents & permissions matrix with one-time ag_ credential reveal banner.",
        )
        manifest.capture_shot(
            page,
            audit,
            filename="05_agents_390.png",
            route="/agents",
            role="admin",
            viewport=(390, 844),
            description="Agents & permissions view at 390x844 mobile width.",
        )

        # 12-14. /logs VERIFIED and Tamper MISMATCH (1440x900, 390x844)
        marker = f"judge_log_{uid}"
        clean_sim = admin_api.simulator_execute(
            "support_agent",
            "customer_db",
            "read",
            {"customer_id": marker},
        )
        assert clean_sim.status_code == 200, clean_sim.text
        log_id = str(clean_sim.json()["request_id"])
        verified_pre = admin_api.wait_for_verification(log_id, timeout=15.0)
        assert verified_pre.get("status") == "VERIFIED", verified_pre

        page.set_viewport_size({"width": 1440, "height": 900})
        navigate_to_route(page, e2e_settings.frontend_url, "logs")
        search_box = page.get_by_placeholder(re.compile(r"search|filter|query|log", re.IGNORECASE))
        if search_box.count() > 0 and search_box.first.is_visible():
            search_box.first.fill(marker)
            page.wait_for_timeout(350)

        click_row_verify(page, marker, log_id)

        _wait_for_text(page, r"\bVERIFIED\b")
        manifest.capture_shot(
            page,
            audit,
            filename="06_logs_verified_1440.png",
            route="/logs",
            role="admin",
            viewport=(1440, 900),
            description="Audit logs verification showing VERIFIED on-chain match with tabular hashes.",
            require_monospace_hashes=True,
        )

        # Tamper PG row and capture MISMATCH
        db_tamper.tamper_request_log(log_id)
        click_row_verify(page, marker, log_id)

        _wait_for_text(page, r"\bMISMATCH\b")
        manifest.capture_shot(
            page,
            audit,
            filename="06_logs_tamper_mismatch_1440.png",
            route="/logs",
            role="admin",
            viewport=(1440, 900),
            description="Audit logs verification after PostgreSQL tamper showing MISMATCH and differing hashes.",
            require_monospace_hashes=True,
        )
        manifest.capture_shot(
            page,
            audit,
            filename="06_logs_390.png",
            route="/logs",
            role="admin",
            viewport=(390, 844),
            description="Audit logs view at 390x844 mobile width.",
        )

        # Restore DB row cleanly before switching to Viewer session.
        db_tamper.restore_all()

        # 15. Viewer read-only /logs (1440x900)
        page.set_viewport_size({"width": 1440, "height": 900})
        ui_logout(page, e2e_settings.frontend_url)
        ui_login(page, e2e_settings.frontend_url, e2e_settings.viewer_user, e2e_settings.viewer_password)
        navigate_to_route(page, e2e_settings.frontend_url, "logs")
        assert_viewer_readonly_surface(page)
        viewer_search = page.get_by_placeholder(re.compile(r"search|filter|query|log", re.IGNORECASE))
        if viewer_search.count() > 0 and viewer_search.first.is_visible():
            viewer_search.first.fill(marker)
            page.wait_for_timeout(350)
        click_row_verify(page, marker, log_id)
        _wait_for_text(page, r"\bVERIFIED\b")

        manifest.capture_shot(
            page,
            audit,
            filename="07_viewer_readonly_logs_1440.png",
            route="/logs",
            role="viewer",
            viewport=(1440, 900),
            description="Read-only auditor/viewer perspective on /logs with verify enabled and mutations locked.",
            require_monospace_hashes=True,
        )

        # Export manifest.json and judge_rubric_input.md
        manifest_path, rubric_path = manifest.export()
        assert manifest_path.is_file()
        assert rubric_path.is_file()

        exported = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert exported["expected_count"] == 15
        assert exported["captured_count"] == 15
        assert exported["all_runtime_clean"] is True
        assert exported["all_dom_invariants_passed"] is True
        captured_names = [s["filename"] for s in exported["screenshots"]]
        expected_names = [s["filename"] for s in EXPECTED_SCREENSHOT_SPECS]
        assert captured_names == expected_names

        rubric_md = rubric_path.read_text(encoding="utf-8")
        for axis in JUDGE_AXES:
            assert axis["name"] in rubric_md
        for fname in expected_names:
            assert fname in rubric_md
    finally:
        if hold_approval_id:
            try:
                admin_api.reject(hold_approval_id, note="Judge manifest cleanup")
            except Exception:
                pass
        if created_agent_id:
            admin_api.set_agent_status(created_agent_id, False)
