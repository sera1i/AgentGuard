"""Tier 1 opaque-box E2E tests: Auth/RBAC, Agent Registry, and Dynamic Tool/Permission Extensibility."""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

import pytest

from helpers.api import AgentGuardAPIClient, extract_items
from helpers.config import E2ESettings
from helpers.db import AuditTamperDBClient


def _suffix() -> str:
    return uuid4().hex[:8]


def _contains_sensitive_secret_field(obj: Any, forbidden_values: set[str]) -> bool:
    """Recursively check JSON payload for leaked password fields or plaintext secret values."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_lower = str(k).lower()
            if key_lower in {"password", "password_hash", "hashed_password", "raw_credential", "api_key_hash"}:
                return True
            if _contains_sensitive_secret_field(v, forbidden_values):
                return True
    elif isinstance(obj, list):
        return any(_contains_sensitive_secret_field(item, forbidden_values) for item in obj)
    elif isinstance(obj, str):
        for secret in forbidden_values:
            if secret and secret in obj:
                return True
    return False


# ---------------------------------------------------------------------------
# A. Auth & RBAC (F1 / R1 — T1-AUTH-01..06)
# ---------------------------------------------------------------------------


@pytest.mark.tier1
def test_t1_auth_01_health_check_contract(live_api: AgentGuardAPIClient) -> None:
    """T1-AUTH-01: GET /health and GET /api/v1/health return healthy DB, chain_mode, and llm_mode."""
    for resp in (live_api.root_health(), live_api.api_health()):
        assert resp.status_code == 200
        body = resp.json()
        assert str(body.get("status", "")).lower() == "ok"
        assert str(body.get("db", "")).lower() == "ok"
        assert body.get("chain_mode")
        assert body.get("llm_mode")


@pytest.mark.tier1
def test_t1_auth_02_admin_login_and_me(
    e2e_settings: E2ESettings,
    live_api: AgentGuardAPIClient,
) -> None:
    """T1-AUTH-02: Seeded admin signs in via POST /auth/login and resolves GET /auth/me."""
    with AgentGuardAPIClient(live_api.base_url, timeout=e2e_settings.request_timeout_seconds) as client:
        login_resp = client.login(e2e_settings.admin_user, e2e_settings.admin_password)
        assert login_resp.status_code == 200
        login_body = login_resp.json()
        assert login_body.get("access_token")
        assert str(login_body.get("token_type", "")).lower() == "bearer"
        user = login_body.get("user") or {}
        assert user.get("role") == "admin"
        assert user.get("username") == e2e_settings.admin_user
        assert user.get("id")

        me_resp = client.me()
        assert me_resp.status_code == 200
        me_body = me_resp.json()
        assert me_body.get("role") == "admin"
        assert me_body.get("username") == e2e_settings.admin_user


@pytest.mark.tier1
def test_t1_auth_03_viewer_login_and_me(
    e2e_settings: E2ESettings,
    live_api: AgentGuardAPIClient,
) -> None:
    """T1-AUTH-03: Seeded viewer/auditor signs in via POST /auth/login and resolves GET /auth/me."""
    with AgentGuardAPIClient(live_api.base_url, timeout=e2e_settings.request_timeout_seconds) as client:
        login_resp = client.login(e2e_settings.viewer_user, e2e_settings.viewer_password)
        assert login_resp.status_code == 200
        login_body = login_resp.json()
        assert login_body.get("access_token")
        assert str(login_body.get("token_type", "")).lower() == "bearer"
        user = login_body.get("user") or {}
        assert user.get("role") == "viewer"
        assert user.get("username") == e2e_settings.viewer_user

        me_resp = client.me()
        assert me_resp.status_code == 200
        assert me_resp.json().get("role") == "viewer"


@pytest.mark.tier1
def test_t1_auth_04_viewer_read_only_access_allowed(viewer_api: AgentGuardAPIClient) -> None:
    """T1-AUTH-04: Viewer role can read all registry, approval, alert, and audit GET endpoints."""
    list_calls = [
        viewer_api.list_agents,
        viewer_api.list_tools,
        viewer_api.list_permissions,
        lambda: viewer_api.list_approvals("ALL"),
        lambda: viewer_api.list_alerts("all"),
        lambda: viewer_api.list_audit_logs(limit=10, offset=0),
        viewer_api.list_permission_changes,
    ]
    for call in list_calls:
        resp = call()
        assert resp.status_code == 200
        items = extract_items(resp.json())
        assert isinstance(items, list)

    status_resp = viewer_api.chain_status()
    assert status_resp.status_code == 200
    status_body = status_resp.json()
    assert isinstance(status_body, dict)
    assert "mode" in status_body
    assert "contract_address" in status_body


@pytest.mark.tier1
def test_t1_auth_05_password_never_leaked_and_hashed_in_pg(
    e2e_settings: E2ESettings,
    live_api: AgentGuardAPIClient,
    db_tamper: AuditTamperDBClient,
) -> None:
    """T1-AUTH-05: Passwords are never returned in auth JSON and are Argon2-hashed in PostgreSQL."""
    for username, password in (
        (e2e_settings.admin_user, e2e_settings.admin_password),
        (e2e_settings.viewer_user, e2e_settings.viewer_password),
    ):
        with AgentGuardAPIClient(live_api.base_url, timeout=e2e_settings.request_timeout_seconds) as client:
            login_resp = client.login(username, password)
            assert login_resp.status_code == 200
            assert not _contains_sensitive_secret_field(login_resp.json(), {password})
            me_resp = client.me()
            assert me_resp.status_code == 200
            assert not _contains_sensitive_secret_field(me_resp.json(), {password})

        stored_hash = db_tamper.fetch_user_password_hash(username)
        assert stored_hash is not None
        assert stored_hash != password
        assert stored_hash.startswith("$argon2"), f"Expected Argon2 hash for {username}, got {stored_hash[:16]!r}"


@pytest.mark.tier1
def test_t1_auth_06_admin_rbac_allows_state_mutations(admin_api: AgentGuardAPIClient) -> None:
    """T1-AUTH-06: Admin role succeeds on agent, tool, and permission mutations."""
    tag = _suffix()
    agent_id: str | None = None
    try:
        agent_resp = admin_api.create_agent(f"RBAC Bot {tag}", f"rbac_bot_{tag}", "Temporary RBAC test agent")
        assert agent_resp.status_code == 201
        agent_id = agent_resp.json()["agent"]["id"]

        tool_resp = admin_api.create_tool(f"rbac_tool_{tag}", f"RBAC Tool {tag}", "Temporary tool", ["read"])
        assert tool_resp.status_code == 201

        perm_resp = admin_api.put_permission(agent_id, f"rbac_tool_{tag}", "read", "*", "ALLOW")
        assert perm_resp.status_code == 200
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


# ---------------------------------------------------------------------------
# B. Agent Registry & Key Lifecycle (F2 / R1 — T1-REG-01..06)
# ---------------------------------------------------------------------------


@pytest.mark.tier1
def test_t1_reg_01_register_agent_returns_one_time_key(admin_api: AgentGuardAPIClient) -> None:
    """T1-REG-01: Registering an agent returns a one-time ag_... key, active status, and key_prefix."""
    tag = _suffix()
    slug = f"reg_agent_{tag}"
    agent_id: str | None = None
    try:
        resp = admin_api.create_agent(f"Reg Agent {tag}", slug, "Tier 1 registration test")
        assert resp.status_code == 201
        body = resp.json()
        raw_cred = str(body.get("raw_credential", ""))
        agent = body.get("agent") or {}
        agent_id = agent["id"]

        assert raw_cred.startswith("ag_")
        assert len(raw_cred) > 10
        assert agent.get("slug") == slug
        assert agent.get("is_active") is True
        assert agent.get("key_prefix")
        assert raw_cred.startswith(str(agent["key_prefix"]))
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier1
def test_t1_reg_02_list_agents_hides_raw_credential(admin_api: AgentGuardAPIClient) -> None:
    """T1-REG-02: GET /agents lists created agents without leaking raw_credential or key hashes."""
    tag = _suffix()
    slug = f"hidden_key_{tag}"
    agent_id: str | None = None
    try:
        created = admin_api.create_agent(f"Hidden Key {tag}", slug, "Verify secret hiding")
        assert created.status_code == 201
        raw_cred = created.json()["raw_credential"]
        agent_id = created.json()["agent"]["id"]

        listed = admin_api.list_agents()
        assert listed.status_code == 200
        agents = extract_items(listed.json())
        match = next((a for a in agents if a.get("id") == agent_id), None)
        assert match is not None
        assert "raw_credential" not in match
        assert "api_key_hash" not in match
        assert "credential_hash" not in match
        assert raw_cred not in json.dumps(match)
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier1
def test_t1_reg_03_authenticate_gateway_with_agent_key(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T1-REG-03: Newly registered agent authenticates to POST /gateway/execute via X-Agent-Key."""
    tag = _suffix()
    agent_id: str | None = None
    try:
        created = admin_api.create_agent(f"Gateway Key {tag}", f"gw_key_{tag}", "Gateway auth test")
        assert created.status_code == 201
        agent_id = created.json()["agent"]["id"]
        raw_cred = created.json()["raw_credential"]

        perm_resp = admin_api.put_permission(agent_id, "customer_db", "read", "*", "ALLOW")
        assert perm_resp.status_code == 200

        gw_resp, _ = live_api.gateway_execute(
            "customer_db",
            "read",
            {"customer_id": "CUST-001"},
            agent_key=raw_cred,
        )
        assert gw_resp.status_code == 200
        gw_body = gw_resp.json()
        assert gw_body.get("decision") == "ALLOW"
        assert gw_body.get("request_id")
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier1
def test_t1_reg_04_rotate_agent_credential_invalidates_old_key(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T1-REG-04: Rotating an agent's credential immediately invalidates the old key and activates the new one."""
    tag = _suffix()
    agent_id: str | None = None
    try:
        created = admin_api.create_agent(f"Rotate Key {tag}", f"rot_key_{tag}", "Rotation test")
        assert created.status_code == 201
        agent_id = created.json()["agent"]["id"]
        old_key = created.json()["raw_credential"]
        assert admin_api.put_permission(agent_id, "customer_db", "read", "*", "ALLOW").status_code == 200

        rot_resp = admin_api.rotate_agent_key(agent_id)
        assert rot_resp.status_code == 200
        rot_body = rot_resp.json()
        new_key = str(rot_body.get("raw_credential", ""))
        assert new_key.startswith("ag_")
        assert new_key != old_key

        old_gw_resp, _ = live_api.gateway_execute("customer_db", "read", {}, agent_key=old_key)
        assert old_gw_resp.status_code == 401

        new_gw_resp, _ = live_api.gateway_execute("customer_db", "read", {}, agent_key=new_key)
        assert new_gw_resp.status_code == 200
        assert new_gw_resp.json().get("decision") == "ALLOW"
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier1
def test_t1_reg_05_disable_agent_rejects_gateway_calls(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T1-REG-05: Disabling an agent emits a permission_change_id and causes gateway calls to return 403."""
    tag = _suffix()
    agent_id: str | None = None
    try:
        created = admin_api.create_agent(f"Disable Bot {tag}", f"dis_bot_{tag}", "Disable test")
        assert created.status_code == 201
        agent_id = created.json()["agent"]["id"]
        raw_key = created.json()["raw_credential"]
        assert admin_api.put_permission(agent_id, "customer_db", "read", "*", "ALLOW").status_code == 200

        status_resp = admin_api.set_agent_status(agent_id, False)
        assert status_resp.status_code == 200
        status_body = status_resp.json()
        assert status_body["agent"]["is_active"] is False
        change_id = status_body.get("permission_change_id") or (status_body.get("permission_change") or {}).get("id")
        assert change_id

        gw_resp, _ = live_api.gateway_execute("customer_db", "read", {}, agent_key=raw_key)
        assert gw_resp.status_code == 403
        gw_json = gw_resp.json()
        if isinstance(gw_json, dict) and "tool_result" in gw_json:
            assert gw_json["tool_result"] is None
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier1
def test_t1_reg_06_reenable_agent_restores_gateway_access(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T1-REG-06: Re-enabling a disabled agent restores its gateway execution access."""
    tag = _suffix()
    agent_id: str | None = None
    try:
        created = admin_api.create_agent(f"Reenable Bot {tag}", f"reen_bot_{tag}", "Reenable test")
        assert created.status_code == 201
        agent_id = created.json()["agent"]["id"]
        raw_key = created.json()["raw_credential"]
        assert admin_api.put_permission(agent_id, "customer_db", "read", "*", "ALLOW").status_code == 200

        assert admin_api.set_agent_status(agent_id, False).status_code == 200
        blocked_resp, _ = live_api.gateway_execute("customer_db", "read", {}, agent_key=raw_key)
        assert blocked_resp.status_code == 403

        reen_resp = admin_api.set_agent_status(agent_id, True)
        assert reen_resp.status_code == 200
        assert reen_resp.json()["agent"]["is_active"] is True

        ok_resp, _ = live_api.gateway_execute("customer_db", "read", {}, agent_key=raw_key)
        assert ok_resp.status_code == 200
        assert ok_resp.json().get("decision") == "ALLOW"
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


# ---------------------------------------------------------------------------
# C. Dynamic Tool & Permission Extensibility (F3 / R1 — T1-EXT-01..06)
# ---------------------------------------------------------------------------


@pytest.mark.tier1
def test_t1_ext_01_register_custom_tool_without_code_change(admin_api: AgentGuardAPIClient) -> None:
    """T1-EXT-01: Registering a new tool via POST /tools succeeds with is_builtin=False."""
    tag = _suffix()
    tool_key = f"ticketing_e2e_{tag}"
    resp = admin_api.create_tool(tool_key, f"Ticketing {tag}", "Custom E2E ticketing tool", ["read", "create"])
    assert resp.status_code == 201
    tool = resp.json().get("tool") or {}
    assert tool.get("key") == tool_key
    assert tool.get("is_builtin") is False
    assert tool.get("is_active") is True
    assert "read" in (tool.get("operations") or [])
    assert "create" in (tool.get("operations") or [])


@pytest.mark.tier1
def test_t1_ext_02_new_tool_appears_in_list_tools(admin_api: AgentGuardAPIClient) -> None:
    """T1-EXT-02: Newly registered custom tool appears in GET /tools as active."""
    tag = _suffix()
    tool_key = f"crm_e2e_{tag}"
    assert admin_api.create_tool(tool_key, f"CRM {tag}", "Custom CRM tool", ["read"]).status_code == 201

    list_resp = admin_api.list_tools()
    assert list_resp.status_code == 200
    tools = extract_items(list_resp.json())
    found = next((t for t in tools if t.get("key") == tool_key), None)
    assert found is not None
    assert found.get("is_active") is True


@pytest.mark.tier1
def test_t1_ext_03_configure_allow_permission_on_new_tool(admin_api: AgentGuardAPIClient) -> None:
    """T1-EXT-03: PUT /permissions configures ALLOW on a custom tool and records permission_change + chain_record."""
    tag = _suffix()
    tool_key = f"perm_tool_{tag}"
    agent_id: str | None = None
    try:
        assert admin_api.create_tool(tool_key, f"Perm Tool {tag}", "Ext tool", ["read"]).status_code == 201
        agent_resp = admin_api.create_agent(f"Ext Agent {tag}", f"ext_agent_{tag}", "Ext test")
        assert agent_resp.status_code == 201
        agent_id = agent_resp.json()["agent"]["id"]

        perm_resp = admin_api.put_permission(agent_id, tool_key, "read", "*", "ALLOW")
        assert perm_resp.status_code == 200
        body = perm_resp.json()
        assert body["permission"]["decision"] == "ALLOW"
        assert body["permission"]["tool_key"] == tool_key
        assert body["permission_change"]["id"]
        assert "chain_record" in body
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier1
def test_t1_ext_04_gateway_executes_newly_registered_tool(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T1-EXT-04: Gateway executes a dynamically registered tool/operation in <1s without code changes."""
    tag = _suffix()
    tool_key = f"dyn_exec_{tag}"
    agent_id: str | None = None
    try:
        assert admin_api.create_tool(tool_key, f"DynExec {tag}", "Dynamic execution", ["read", "create"]).status_code == 201
        agent_resp = admin_api.create_agent(f"DynExec Agent {tag}", f"dyn_exec_ag_{tag}", "DynExec")
        assert agent_resp.status_code == 201
        agent_id = agent_resp.json()["agent"]["id"]
        raw_key = agent_resp.json()["raw_credential"]

        assert admin_api.put_permission(agent_id, tool_key, "read", "*", "ALLOW").status_code == 200

        gw_resp, elapsed_ms = live_api.gateway_execute(
            tool_key,
            "read",
            {"ticket_id": "TCK-42"},
            agent_key=raw_key,
        )
        assert gw_resp.status_code == 200
        gw_body = gw_resp.json()
        assert gw_body.get("decision") == "ALLOW"
        assert float(gw_body.get("policy_decision_ms", elapsed_ms)) < 1000.0
        assert gw_body.get("tool_result") is not None
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier1
def test_t1_ext_05_update_permission_to_hold_and_block(admin_api: AgentGuardAPIClient) -> None:
    """T1-EXT-05: Toggling a rule ALLOW -> HOLD -> BLOCK updates GET /permissions and emits audit records."""
    tag = _suffix()
    tool_key = f"toggle_tool_{tag}"
    agent_id: str | None = None
    try:
        assert admin_api.create_tool(tool_key, f"Toggle {tag}", "Toggle tool", ["read"]).status_code == 201
        agent_resp = admin_api.create_agent(f"Toggle Agent {tag}", f"toggle_ag_{tag}", "Toggle")
        assert agent_resp.status_code == 201
        agent_id = agent_resp.json()["agent"]["id"]

        for decision in ("ALLOW", "HOLD", "BLOCK"):
            put_resp = admin_api.put_permission(agent_id, tool_key, "read", "*", decision)
            assert put_resp.status_code == 200
            put_body = put_resp.json()
            assert put_body["permission"]["decision"] == decision
            assert put_body["permission_change"]["id"]
            assert put_body.get("chain_record") is not None

            perms = extract_items(admin_api.list_permissions().json())
            matching = [
                p
                for p in perms
                if str(p.get("agent_id")) == str(agent_id)
                and p.get("tool_key") == tool_key
                and p.get("operation") == "read"
                and p.get("scope") == "*"
            ]
            assert len(matching) == 1
            assert matching[0]["decision"] == decision
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier1
def test_t1_ext_06_permission_change_recorded_in_audit_trail(admin_api: AgentGuardAPIClient) -> None:
    """T1-EXT-06: Permission mutations and agent status changes appear chronologically in /audit/permission-changes."""
    tag = _suffix()
    tool_key = f"audit_perm_{tag}"
    agent_id: str | None = None
    change_ids: list[str] = []
    try:
        assert admin_api.create_tool(tool_key, f"AuditPerm {tag}", "Audit trail test", ["read"]).status_code == 201
        agent_resp = admin_api.create_agent(f"AuditPerm Agent {tag}", f"audit_perm_ag_{tag}", "Audit trail")
        assert agent_resp.status_code == 201
        agent_id = agent_resp.json()["agent"]["id"]

        p1 = admin_api.put_permission(agent_id, tool_key, "read", "*", "ALLOW")
        assert p1.status_code == 200
        change_ids.append(str(p1.json()["permission_change"]["id"]))

        p2 = admin_api.put_permission(agent_id, tool_key, "read", "*", "BLOCK")
        assert p2.status_code == 200
        change_ids.append(str(p2.json()["permission_change"]["id"]))

        st = admin_api.set_agent_status(agent_id, False)
        assert st.status_code == 200
        st_body = st.json()
        st_change_id = st_body.get("permission_change_id") or (st_body.get("permission_change") or {}).get("id")
        assert st_change_id
        change_ids.append(str(st_change_id))

        history_resp = admin_api.list_permission_changes()
        assert history_resp.status_code == 200
        history = extract_items(history_resp.json())
        id_to_item = {str(item["id"]): item for item in history if "id" in item}
        for cid in change_ids:
            assert cid in id_to_item, f"Permission change {cid} missing from /audit/permission-changes"

        # Verify timestamps are non-decreasing for our recorded sequence.
        timestamps = [str(id_to_item[cid].get("created_at", "")) for cid in change_ids]
        if all(timestamps):
            assert timestamps == sorted(timestamps)
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)
