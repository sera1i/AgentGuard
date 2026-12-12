"""Tier 2 opaque-box E2E tests: Auth/RBAC, Agent Registry, and Extensibility Boundary/Security."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from pathlib import Path
from uuid import uuid4

import pytest

from helpers.api import AgentGuardAPIClient, extract_items
from helpers.config import E2ESettings

_NIL_UUID = "00000000-0000-0000-0000-000000000000"
_REPO_ROOT = Path(__file__).resolve().parents[2]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _build_expired_jwt(username: str = "admin") -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url(json.dumps({"sub": username, "role": "admin", "exp": 1000000}).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = _b64url(hmac.new(b"wrong-test-secret", signing_input, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def _find_agent_id(admin_api: AgentGuardAPIClient, slug: str) -> str:
    agents = extract_items(admin_api.list_agents().json())
    match = next((a for a in agents if a.get("slug") == slug), None)
    assert match is not None, f"Seeded agent {slug!r} not found"
    return str(match["id"])


# ---------------------------------------------------------------------------
# A. Auth & RBAC Boundary Cases (F1 — T2-AUTH-01..06)
# ---------------------------------------------------------------------------


@pytest.mark.tier2
def test_t2_auth_01_invalid_password_for_valid_user(
    e2e_settings: E2ESettings,
    live_api: AgentGuardAPIClient,
) -> None:
    """T2-AUTH-01: Invalid password for an existing user returns 401 with no token issued."""
    resp = live_api.login(e2e_settings.admin_user, "WrongPassword!999", set_token=False)
    assert resp.status_code == 401
    assert "access_token" not in (resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {})


@pytest.mark.tier2
def test_t2_auth_02_nonexistent_username(live_api: AgentGuardAPIClient) -> None:
    """T2-AUTH-02: Nonexistent username returns 401 cleanly (never 500)."""
    resp = live_api.login(f"ghost_user_{uuid4().hex[:8]}", "SomePassword123", set_token=False)
    assert resp.status_code == 401
    assert "access_token" not in resp.json()


@pytest.mark.tier2
def test_t2_auth_03_malformed_tampered_expired_jwt(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T2-AUTH-03: Malformed, signature-tampered, and expired JWTs are all rejected with 401."""
    real_token = str(admin_api.token or "")
    assert real_token
    parts = real_token.split(".")
    if len(parts) == 3:
        last_char = parts[2][-1]
        flipped = "A" if last_char != "A" else "B"
        tampered_token = f"{parts[0]}.{parts[1]}.{parts[2][:-1]}{flipped}"
    else:
        tampered_token = real_token + "_tampered"

    expired_token = _build_expired_jwt()

    for bad_token in ("garbage-not-a-jwt", tampered_token, expired_token):
        with live_api.with_token(bad_token) as bad_client:
            resp = bad_client.me()
            assert resp.status_code == 401


@pytest.mark.tier2
def test_t2_auth_04_missing_authorization_header(live_api: AgentGuardAPIClient) -> None:
    """T2-AUTH-04: Protected REST endpoints return 401 when Authorization header is omitted."""
    for path in ("/api/v1/auth/me", "/api/v1/agents", "/api/v1/audit/logs"):
        resp = live_api.request("GET", path, include_bearer=False)
        assert resp.status_code == 401


@pytest.mark.tier2
def test_t2_auth_05_viewer_403_on_every_mutating_endpoint(
    admin_api: AgentGuardAPIClient,
    viewer_api: AgentGuardAPIClient,
) -> None:
    """T2-AUTH-05: Viewer role receives 403 Forbidden on every single mutating endpoint with zero state changes."""
    support_id = _find_agent_id(admin_api, "support_agent")
    approval_id: str | None = None
    alert_id: str | None = None
    try:
        hold_sim = admin_api.simulator_execute(
            "support_agent",
            "email",
            "send",
            {"recipient": f"rbac-hold-{uuid4().hex[:6]}@partner.example", "body": "Viewer 403 test"},
        )
        assert hold_sim.status_code == 200
        approval_id = str(hold_sim.json()["approval_id"])

        demo = admin_api.run_prompt_injection_demo()
        assert demo.status_code == 200
        alert_id = str(demo.json()["alert"]["id"])

        mutating_calls = [
            ("POST /agents", lambda: viewer_api.create_agent("Blocked", f"blocked_{uuid4().hex[:6]}", "No")),
            ("PATCH /agents/{id}/status", lambda: viewer_api.set_agent_status(support_id, False)),
            ("POST /agents/{id}/rotate-credential", lambda: viewer_api.rotate_agent_key(support_id)),
            ("POST /tools", lambda: viewer_api.create_tool(f"vtool_{uuid4().hex[:6]}", "VTool", "No", ["read"])),
            ("PUT /permissions", lambda: viewer_api.put_permission(support_id, "finance_records", "read", "*", "ALLOW")),
            ("POST /simulator/execute", lambda: viewer_api.simulator_execute("support_agent", "customer_db", "read", {})),
            ("POST /demo/prompt-injection", lambda: viewer_api.run_prompt_injection_demo()),
            ("POST /approvals/{id}/approve", lambda: viewer_api.approve(approval_id, note="Viewer attempt")),
            ("POST /approvals/{id}/reject", lambda: viewer_api.reject(approval_id, note="Viewer attempt")),
            ("POST /alerts/{id}/acknowledge", lambda: viewer_api.acknowledge_alert(alert_id)),
            ("POST /audit/chain/retry", lambda: viewer_api.chain_retry()),
        ]
        for label, call in mutating_calls:
            resp = call()
            assert resp.status_code == 403, f"Expected 403 for viewer calling {label}, got {resp.status_code}"

        # Confirm approval remained PENDING and alert remained unacknowledged.
        pending = extract_items(admin_api.list_approvals("PENDING").json())
        assert any(str(a.get("id")) == approval_id for a in pending)
        unack = extract_items(admin_api.list_alerts(acknowledged=False).json())
        assert any(str(a.get("id")) == alert_id for a in unack)
    finally:
        if approval_id:
            admin_api.reject(approval_id, note="Cleanup after viewer 403 check")
        if alert_id:
            admin_api.acknowledge_alert(alert_id)


@pytest.mark.tier2
def test_t2_auth_06_source_code_secret_scan() -> None:
    """T2-AUTH-06: Static source scan of backend/, frontend/, contracts/ finds zero hardcoded API or wallet keys."""
    scan_roots = [p for p in (_REPO_ROOT / "backend", _REPO_ROOT / "frontend", _REPO_ROOT / "contracts") if p.is_dir()]
    assert scan_roots, "Expected at least backend/ directory to exist for static secret scan."

    skip_dirs = {".venv", "node_modules", "__pycache__", "dist", "build", ".pytest_cache", ".ruff_cache", "tests"}
    allowed_exts = {".py", ".ts", ".tsx", ".js", ".jsx", ".sol", ".json", ".toml", ".yaml", ".yml"}

    sk_pattern = re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")
    priv_key_assign_pattern = re.compile(
        r"""(?:private_key|priv_key|wallet_key|backend_private_key|eth_backend_private_key|signing_key)\s*[:=]\s*["'](?:0x)?[0-9a-fA-F]{64}["']""",
        re.IGNORECASE,
    )
    placeholder_tokens = ("example", "placeholder", "dummy", "your_", "changeme", "xxxx")

    findings: list[str] = []
    for root in scan_roots:
        for file_path in root.rglob("*"):
            if not file_path.is_file():
                continue
            if any(part in skip_dirs for part in file_path.parts):
                continue
            if file_path.name.startswith("test_") or file_path.suffix not in allowed_exts:
                continue
            text = file_path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in enumerate(text.splitlines(), start=1):
                lower_line = line.lower()
                if any(tok in lower_line for tok in placeholder_tokens):
                    continue
                if sk_pattern.search(line):
                    findings.append(f"{file_path.relative_to(_REPO_ROOT)}:{lineno} potential sk- API key")
                if priv_key_assign_pattern.search(line):
                    findings.append(f"{file_path.relative_to(_REPO_ROOT)}:{lineno} potential 64-hex private key")

    assert not findings, "Hardcoded secrets found in source:\n" + "\n".join(findings)


# ---------------------------------------------------------------------------
# B. Agent Registry & Key Lifecycle Boundary Cases (F2 — T2-REG-01..06)
# ---------------------------------------------------------------------------


@pytest.mark.tier2
def test_t2_reg_01_missing_x_agent_key_header(live_api: AgentGuardAPIClient) -> None:
    """T2-REG-01: POST /gateway/execute without X-Agent-Key returns 401."""
    resp, _ = live_api.gateway_execute("customer_db", "read", {}, omit_agent_key=True)
    assert resp.status_code == 401


@pytest.mark.tier2
def test_t2_reg_02_malformed_x_agent_key_values(live_api: AgentGuardAPIClient) -> None:
    """T2-REG-02: Malformed, empty, Bearer-prefixed, and SQLi X-Agent-Key values return 401 (never 500)."""
    for bad_key in ("", "Bearer foo", "invalid_prefix_123", "' OR 1=1--", "ag_"):
        resp, _ = live_api.gateway_execute("customer_db", "read", {}, agent_key=bad_key)
        assert resp.status_code == 401, f"Expected 401 for key {bad_key!r}, got {resp.status_code}"


@pytest.mark.tier2
def test_t2_reg_03_unknown_valid_format_ag_key(live_api: AgentGuardAPIClient) -> None:
    """T2-REG-03: Unknown well-formed ag_... credential returns 401."""
    resp, _ = live_api.gateway_execute(
        "customer_db",
        "read",
        {},
        agent_key="ag_unknown_0000000000000000",
    )
    assert resp.status_code == 401


@pytest.mark.tier2
def test_t2_reg_04_duplicate_agent_slug_rejected(admin_api: AgentGuardAPIClient) -> None:
    """T2-REG-04: Creating an agent with an existing slug returns 400 or 409 (never 500)."""
    resp = admin_api.create_agent("Dup Support", "support_agent", "Should fail duplicate slug")
    assert resp.status_code in {400, 409}


@pytest.mark.tier2
def test_t2_reg_05_disabled_agent_attempting_allowed_op_blocked(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T2-REG-05: Disabled agent is rejected with 403 even when it has an ALLOW permission rule."""
    tag = uuid4().hex[:8]
    agent_id: str | None = None
    try:
        created = admin_api.create_agent(f"DisAllow {tag}", f"dis_allow_{tag}", "Disabled agent priority check")
        assert created.status_code == 201
        agent_id = created.json()["agent"]["id"]
        raw_key = created.json()["raw_credential"]
        assert admin_api.put_permission(agent_id, "customer_db", "read", "*", "ALLOW").status_code == 200

        ok_resp, _ = live_api.gateway_execute("customer_db", "read", {}, agent_key=raw_key)
        assert ok_resp.status_code == 200

        assert admin_api.set_agent_status(agent_id, False).status_code == 200
        dis_resp, _ = live_api.gateway_execute("customer_db", "read", {}, agent_key=raw_key)
        assert dis_resp.status_code == 403
        body = dis_resp.json()
        if isinstance(body, dict) and "tool_result" in body:
            assert body["tool_result"] is None
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier2
def test_t2_reg_06_rotate_or_status_on_nonexistent_agent_id(admin_api: AgentGuardAPIClient) -> None:
    """T2-REG-06: Status update and credential rotation on nonexistent agent UUID return 404."""
    assert admin_api.set_agent_status(_NIL_UUID, False).status_code == 404
    assert admin_api.rotate_agent_key(_NIL_UUID).status_code == 404


# ---------------------------------------------------------------------------
# C. Dynamic Tool & Permission Extensibility Boundary Cases (F3 — T2-EXT-01..05)
# ---------------------------------------------------------------------------


@pytest.mark.tier2
def test_t2_ext_01_duplicate_tool_key_rejected(admin_api: AgentGuardAPIClient) -> None:
    """T2-EXT-01: Registering a tool with an already-existing key returns 400 or 409."""
    resp = admin_api.create_tool("customer_db", "Dup Tool", "Duplicate built-in key", ["read"])
    assert resp.status_code in {400, 409}


@pytest.mark.tier2
def test_t2_ext_02_empty_operations_or_invalid_decision_enum(admin_api: AgentGuardAPIClient) -> None:
    """T2-EXT-02: Empty operations list on POST /tools and invalid decision enum on PUT /permissions return 422."""
    empty_ops_resp = admin_api.create_tool(f"empty_ops_{uuid4().hex[:8]}", "Empty Ops", "Invalid", [])
    assert empty_ops_resp.status_code == 422

    support_id = _find_agent_id(admin_api, "support_agent")
    bad_decision_resp = admin_api.put_permission(support_id, "customer_db", "read", "*", "MAYBE")
    assert bad_decision_resp.status_code == 422


@pytest.mark.tier2
def test_t2_ext_03_permission_on_unknown_tool_or_operation(admin_api: AgentGuardAPIClient) -> None:
    """T2-EXT-03: PUT /permissions with unknown tool_key or unregistered operation returns 4xx (never 500)."""
    support_id = _find_agent_id(admin_api, "support_agent")
    unknown_tool = admin_api.put_permission(support_id, f"unknown_tool_{uuid4().hex[:8]}", "read", "*", "ALLOW")
    assert unknown_tool.status_code in {400, 404}

    unknown_op = admin_api.put_permission(support_id, "customer_db", "nonexistent_op_xyz", "*", "ALLOW")
    assert unknown_op.status_code in {400, 404, 422}


@pytest.mark.tier2
def test_t2_ext_04_exact_scope_vs_wildcard_precedence(
    admin_api: AgentGuardAPIClient,
    live_api: AgentGuardAPIClient,
) -> None:
    """T2-EXT-04: Exact scope ('internal') takes deterministic precedence over wildcard ('*')."""
    tag = uuid4().hex[:8]
    agent_id: str | None = None
    try:
        created = admin_api.create_agent(f"Scope Agent {tag}", f"scope_ag_{tag}", "Scope precedence test")
        assert created.status_code == 201
        agent_id = created.json()["agent"]["id"]
        raw_key = created.json()["raw_credential"]

        assert admin_api.put_permission(agent_id, "email", "send", "*", "BLOCK").status_code == 200
        assert admin_api.put_permission(agent_id, "email", "send", "internal", "ALLOW").status_code == 200

        internal_resp, _ = live_api.gateway_execute(
            "email",
            "send",
            {"recipient": "ops@startup.internal", "subject": "Hi", "body": "Internal ping"},
            agent_key=raw_key,
        )
        assert internal_resp.status_code == 200
        assert internal_resp.json().get("decision") == "ALLOW"

        external_resp, _ = live_api.gateway_execute(
            "email",
            "send",
            {"recipient": "ext@partner.example", "subject": "Hi", "body": "External ping"},
            agent_key=raw_key,
        )
        assert external_resp.status_code == 403
        assert external_resp.json().get("decision") == "BLOCK"
    finally:
        if agent_id is not None:
            admin_api.set_agent_status(agent_id, False)


@pytest.mark.tier2
def test_t2_ext_05_unknown_operation_invoked_at_gateway(admin_api: AgentGuardAPIClient) -> None:
    """T2-EXT-05: Invoking an unknown operation at the gateway is denied by default (403 BLOCK)."""
    resp = admin_api.simulator_execute("support_agent", "customer_db", "drop_table", {})
    assert resp.status_code == 200
    body = resp.json()
    assert body.get("gateway_http_status") == 403
    assert body.get("decision") == "BLOCK"
    assert body.get("tool_result") is None
