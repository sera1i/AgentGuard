"""Self-tests verifying the E2E infrastructure, helpers, mock servers, and Chromium launch."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import httpx
import pytest
from PIL import Image

from helpers.api import (
    HEALTHY_AI_STATUSES,
    SKIPPED_AI_STATUSES,
    AgentGuardAPIClient,
    extract_items,
    normalize_ai_status,
)
from helpers.browser import (
    BrowserAuditSession,
    capture_viewport_screenshots,
    check_taste_design_invariants,
    resolve_chromium_executable,
)
from helpers.chain import (
    AGENT_GUARD_AUDIT_ABI,
    compute_record_id,
    compute_record_id_hex,
    normalize_bytes32,
)
from helpers.config import E2ESettings, normalize_pg_dsn
from helpers.db import (
    PERMISSION_CHANGE_TAMPER_CANDIDATES,
    REQUEST_LOG_TAMPER_CANDIDATES,
    AuditTamperDBClient,
)
from helpers.harness import (
    ContractMockServer,
    LiveStackUnavailableError,
    assert_live_stack_reachable,
)
from helpers.llm import LocalOpenAIMockServer


@pytest.mark.selftest
def test_config_from_env_and_pg_dsn_normalization(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGUARD_E2E_MODE", "live")
    monkeypatch.setenv("AGENTGUARD_BASE_URL", "http://127.0.0.1:8123/")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@127.0.0.1:5432/db")
    monkeypatch.setenv("SEED_ADMIN_USER", "adm")
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", "pw-adm")
    monkeypatch.setenv("SEED_VIEWER_USER", "aud")
    monkeypatch.setenv("SEED_VIEWER_PASSWORD", "pw-aud")

    settings = E2ESettings.from_env()
    assert settings.is_live is True
    assert settings.base_url == "http://127.0.0.1:8123"
    assert settings.frontend_url == "http://127.0.0.1:8123"
    assert settings.pg_dsn == "postgresql://u:p@127.0.0.1:5432/db"
    assert settings.admin_user == "adm"
    assert settings.admin_password == "pw-adm"
    assert settings.viewer_user == "aud"
    assert settings.viewer_password == "pw-aud"
    assert settings.eth_non_backend_private_key.startswith("0x")
    assert len(settings.eth_non_backend_private_key) == 66

    assert normalize_pg_dsn("postgresql+asyncpg://a:b@localhost:5432/c") == (
        "postgresql://a:b@localhost:5432/c"
    )

    monkeypatch.setenv("AGENTGUARD_E2E_MODE", "invalid_mode")
    with pytest.raises(ValueError, match="AGENTGUARD_E2E_MODE"):
        E2ESettings.from_env()


@pytest.mark.selftest
def test_live_stack_probe_never_falls_back_to_mock() -> None:
    mock_settings = E2ESettings(mode="mock", base_url="http://127.0.0.1:1")
    with pytest.raises(LiveStackUnavailableError, match="must be 'live'"):
        assert_live_stack_reachable(mock_settings)

    unreachable_live = E2ESettings(mode="live", base_url="http://127.0.0.1:1")
    with pytest.raises(LiveStackUnavailableError, match="unreachable"):
        assert_live_stack_reachable(unreachable_live, timeout=0.5)


@pytest.mark.selftest
def test_api_client_against_contract_mock_server(selftest_server: ContractMockServer) -> None:
    base = AgentGuardAPIClient(selftest_server.base_url)
    try:
        assert base.root_health().status_code == 200
        health_resp = base.api_health()
        assert health_resp.status_code == 200
        assert health_resp.json()["status"] == "ok"

        admin = base.as_admin(selftest_server.admin_user, selftest_server.admin_password)
        viewer = base.as_viewer(selftest_server.viewer_user, selftest_server.viewer_password)
        try:
            assert admin.me().json()["role"] == "admin"
            assert viewer.me().json()["role"] == "viewer"
            assert viewer.create_agent("Blocked", "blocked_viewer").status_code == 403

            created = admin.create_agent("QA Bot", "qa_bot_selftest", "Selftest agent")
            assert created.status_code == 201
            agent_id = created.json()["agent"]["id"]
            raw_key = created.json()["raw_credential"]
            assert raw_key.startswith("ag_")

            tool_resp = admin.create_tool("ticketing_selftest", "Ticketing", "Test tool", ["read"])
            assert tool_resp.status_code == 201
            assert any(t["key"] == "ticketing_selftest" for t in extract_items(admin.list_tools().json()))

            perm_resp = admin.put_permission(agent_id, "ticketing_selftest", "read", "*", "ALLOW")
            assert perm_resp.status_code == 200
            change_id = perm_resp.json()["permission_change"]["id"]
            assert admin.wait_for_verification(change_id, record_type="PERMISSION_CHANGE")["status"] == "VERIFIED"

            agent_client = base.with_agent_key(raw_key)
            try:
                gw_resp, elapsed_ms = agent_client.gateway_execute("ticketing_selftest", "read", {"id": 1})
                assert gw_resp.status_code == 200
                assert elapsed_ms < 1000.0
                gw_body = gw_resp.json()
                assert gw_body["decision"] == "ALLOW"
                assert normalize_ai_status(gw_body["ai_status"]) in SKIPPED_AI_STATUSES
                assert admin.wait_for_verification(gw_body["request_id"])["status"] == "VERIFIED"

                rot_resp = admin.rotate_agent_key(agent_id)
                assert rot_resp.status_code == 200
                new_key = rot_resp.json()["raw_credential"]

                old_resp, _ = agent_client.gateway_execute("ticketing_selftest", "read", {})
                assert old_resp.status_code == 401
                new_resp, _ = agent_client.gateway_execute("ticketing_selftest", "read", {}, agent_key=new_key)
                assert new_resp.status_code == 200

                assert admin.set_agent_status(agent_id, False).status_code == 200
                dis_resp, _ = agent_client.gateway_execute("ticketing_selftest", "read", {}, agent_key=new_key)
                assert dis_resp.status_code == 403
            finally:
                agent_client.close()

            # Simulator + Approval + Prompt Injection + Alerts
            hold_sim = admin.simulator_execute(
                "support_agent",
                "email",
                "send",
                {"recipient": "partner@outside.example", "body": "Weekly status"},
            )
            assert hold_sim.status_code == 200
            hold_body = hold_sim.json()
            assert hold_body["gateway_http_status"] == 202
            assert hold_body["decision"] == "HOLD"
            assert normalize_ai_status(hold_body["ai_status"]) in HEALTHY_AI_STATUSES
            approval_id = hold_body["approval_id"]
            assert any(a["id"] == approval_id for a in extract_items(admin.list_approvals("PENDING").json()))
            assert admin.approve(approval_id, note="Approved in selftest").status_code == 200
            assert admin.approve(approval_id).status_code == 409

            demo_resp = admin.run_prompt_injection_demo()
            assert demo_resp.status_code == 200
            demo_body = demo_resp.json()
            assert demo_body["gateway_result"]["decision"] == "BLOCK"
            alert_id = demo_body["alert"]["id"]
            assert any(a["id"] == alert_id for a in extract_items(viewer.list_alerts(False).json()))
            assert admin.acknowledge_alert(alert_id).status_code == 200
            assert admin.chain_status().status_code == 200
            assert admin.chain_retry().status_code == 200
        finally:
            admin.close()
            viewer.close()
    finally:
        base.close()


@pytest.mark.selftest
def test_llm_mock_server_modes_and_restart_on_same_port() -> None:
    with LocalOpenAIMockServer(timeout_delay_seconds=0.35) as srv:
        url = srv.completions_url
        ok_resp = httpx.post(url, json={"model": "gpt-test", "messages": []}, timeout=2.0)
        assert ok_resp.status_code == 200
        assert "choices" in ok_resp.json()

        srv.set_mode("error_503")
        err_resp = httpx.post(url, json={"model": "gpt-test", "messages": []}, timeout=2.0)
        assert err_resp.status_code == 503

        srv.set_mode("malformed")
        bad_resp = httpx.post(url, json={"model": "gpt-test", "messages": []}, timeout=2.0)
        assert bad_resp.status_code == 200
        assert "<html>" in bad_resp.text

        srv.set_mode("timeout")
        with pytest.raises(httpx.ReadTimeout):
            httpx.post(url, json={"model": "gpt-test", "messages": []}, timeout=0.1)

        assert len(srv.requests) >= 4
        saved_port = srv.port
        srv.stop()
        with pytest.raises(httpx.ConnectError):
            httpx.post(url, json={"model": "gpt-test", "messages": []}, timeout=1.0)

        srv.set_mode("ok")
        srv.start()
        assert srv.port == saved_port
        recovered = httpx.post(srv.completions_url, json={"model": "gpt-test", "messages": []}, timeout=2.0)
        assert recovered.status_code == 200


@pytest.mark.selftest
def test_chain_and_db_pure_helpers() -> None:
    expected = hashlib.sha256(b"REQUEST_LOG:abc-123").digest()
    assert compute_record_id("REQUEST_LOG", "abc-123") == expected
    assert compute_record_id_hex("REQUEST_LOG", "abc-123") == "0x" + expected.hex()
    assert normalize_bytes32("0x" + expected.hex()) == expected
    assert normalize_bytes32(expected.hex()) == expected

    fn_names = {entry.get("name") for entry in AGENT_GUARD_AUDIT_ABI}
    assert {"recordHash", "getRecord", "backendWriter", "HashRecorded"} <= fn_names

    col = AuditTamperDBClient.select_tamper_column(
        ["id", "decision", "reason", "created_at"],
        None,
        REQUEST_LOG_TAMPER_CANDIDATES,
    )
    assert col == "reason"

    perm_col = AuditTamperDBClient.select_tamper_column(
        ["id", "new_decision", "scope"],
        None,
        PERMISSION_CHANGE_TAMPER_CANDIDATES,
    )
    assert perm_col == "new_decision"

    with pytest.raises(KeyError):
        AuditTamperDBClient.select_tamper_column(["id"], "nonexistent", REQUEST_LOG_TAMPER_CANDIDATES)


@pytest.mark.selftest
def test_browser_chromium_launch_taste_checks_and_screenshots(
    selftest_server: ContractMockServer,
    audited_page: tuple,
) -> None:
    exe = resolve_chromium_executable(headless=True)
    assert exe is not None and Path(exe).is_file(), "Cached Playwright Chromium binary not found"

    page, audit = audited_page
    assert isinstance(audit, BrowserAuditSession)

    page.goto(f"{selftest_server.base_url}/login", wait_until="networkidle")
    audit.assert_clean()
    login_report = check_taste_design_invariants(page)
    assert login_report["hasHorizontalOverflow"] is False
    assert login_report["bodyFontSize"] >= 14

    page.goto(f"{selftest_server.base_url}/overview", wait_until="networkidle")
    audit.assert_clean()

    shot_dir = Path(__file__).resolve().parents[1] / "artifacts" / "selftest_screenshots"
    if shot_dir.exists():
        shutil.rmtree(shot_dir)
    try:
        shots = capture_viewport_screenshots(
            page,
            shot_dir,
            "selftest_overview",
            verify_design=True,
        )
        assert len(shots) == 3
        for shot_path in shots:
            assert shot_path.is_file()
            with Image.open(shot_path) as img:
                assert img.width > 0 and img.height > 0
    finally:
        if shot_dir.exists():
            shutil.rmtree(shot_dir)

    # Prove check_taste_design_invariants genuinely catches violet & overflow violations.
    page.set_content(
        """
        <html><body style="font-size: 16px;">
          <h1 style="font-weight: 500;">Bad Page</h1>
          <button style="height: 48px; background-color: #8B5CF6; color: #FFFFFF;">Violet</button>
        </body></html>
        """
    )
    with pytest.raises(AssertionError, match="violet"):
        check_taste_design_invariants(page)
