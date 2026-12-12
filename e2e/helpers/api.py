"""Typed opaque-box HTTP client wrapping AgentGuard's FastAPI REST API."""

from __future__ import annotations

import time
from typing import Any, Literal

import httpx

HEALTHY_AI_STATUSES: frozenset[str] = frozenset({"COMPLETED", "LLM", "OK", "GENERATED"})
FALLBACK_AI_STATUSES: frozenset[str] = frozenset({"UNAVAILABLE", "FALLBACK", "DEGRADED", "ERROR"})
SKIPPED_AI_STATUSES: frozenset[str] = frozenset({"SKIPPED", "NONE", "N/A", ""})


def normalize_ai_status(value: str | None) -> str:
    """Normalize uncontracted ai_status casing/whitespace for defensive assertions."""
    if value is None:
        return ""
    return str(value).strip().upper()


def extract_items(data: Any) -> list[dict[str, Any]]:
    """Extract list payloads defensively from `{items: [...]}` or bare `[...]` envelopes."""
    if isinstance(data, dict) and isinstance(data.get("items"), list):
        return list(data["items"])
    if isinstance(data, list):
        return list(data)
    raise TypeError(f"Expected list or {{'items': list}} envelope, got {type(data).__name__}: {data!r}")


class AgentGuardAPIClient:
    """Opaque-box REST API client for AgentGuard (`/health` and `/api/v1/*`)."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        agent_key: str | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.token = token
        self.agent_key = agent_key
        self._client = httpx.Client(base_url=self.base_url, timeout=timeout)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> AgentGuardAPIClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _auth_headers(
        self,
        *,
        bearer: str | None = None,
        agent_key: str | None = None,
        include_bearer: bool = True,
        include_agent_key: bool = False,
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        effective_bearer = bearer if bearer is not None else self.token
        effective_agent_key = agent_key if agent_key is not None else self.agent_key
        if include_bearer and effective_bearer:
            headers["Authorization"] = f"Bearer {effective_bearer}"
        if include_agent_key and effective_agent_key is not None:
            headers["X-Agent-Key"] = effective_agent_key
        return headers

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json: Any = None,
        include_bearer: bool = True,
        include_agent_key: bool = False,
    ) -> httpx.Response:
        merged_headers = self._auth_headers(
            include_bearer=include_bearer,
            include_agent_key=include_agent_key,
        )
        if headers:
            merged_headers.update(headers)
        return self._client.request(
            method,
            path,
            headers=merged_headers,
            params=params,
            json=json,
        )

    def with_token(self, token: str | None) -> AgentGuardAPIClient:
        return AgentGuardAPIClient(
            self.base_url,
            token=token,
            agent_key=self.agent_key,
            timeout=self.timeout,
        )

    def with_agent_key(self, agent_key: str | None) -> AgentGuardAPIClient:
        return AgentGuardAPIClient(
            self.base_url,
            token=None,
            agent_key=agent_key,
            timeout=self.timeout,
        )

    def as_user(self, username: str, password: str) -> AgentGuardAPIClient:
        client = AgentGuardAPIClient(self.base_url, timeout=self.timeout)
        resp = client.login(username, password, set_token=True)
        resp.raise_for_status()
        return client

    def as_admin(self, username: str = "admin", password: str = "") -> AgentGuardAPIClient:
        return self.as_user(username, password)

    def as_viewer(self, username: str = "auditor", password: str = "") -> AgentGuardAPIClient:
        return self.as_user(username, password)

    # --- Health ---
    def root_health(self) -> httpx.Response:
        return self.request("GET", "/health", include_bearer=False)

    def api_health(self) -> httpx.Response:
        return self.request("GET", "/api/v1/health", include_bearer=False)

    def health(self, *, api_v1: bool = True) -> httpx.Response:
        return self.api_health() if api_v1 else self.root_health()

    # --- Auth (R1) ---
    def login(self, username: str, password: str, *, set_token: bool = True) -> httpx.Response:
        resp = self.request(
            "POST",
            "/api/v1/auth/login",
            json={"username": username, "password": password},
            include_bearer=False,
        )
        if set_token and resp.status_code == 200:
            payload = resp.json()
            if isinstance(payload, dict) and payload.get("access_token"):
                self.token = str(payload["access_token"])
        return resp

    def me(self) -> httpx.Response:
        return self.request("GET", "/api/v1/auth/me")

    # --- Agents, Tools & Permissions (R1) ---
    def list_agents(self) -> httpx.Response:
        return self.request("GET", "/api/v1/agents")

    def create_agent(self, name: str, slug: str, description: str = "") -> httpx.Response:
        return self.request(
            "POST",
            "/api/v1/agents",
            json={"name": name, "slug": slug, "description": description},
        )

    def set_agent_status(self, agent_id: str, is_active: bool) -> httpx.Response:
        return self.request(
            "PATCH",
            f"/api/v1/agents/{agent_id}/status",
            json={"is_active": is_active},
        )

    def rotate_agent_key(self, agent_id: str) -> httpx.Response:
        return self.request("POST", f"/api/v1/agents/{agent_id}/rotate-credential")

    def list_tools(self) -> httpx.Response:
        return self.request("GET", "/api/v1/tools")

    def create_tool(
        self,
        key: str,
        name: str,
        description: str,
        operations: list[str],
    ) -> httpx.Response:
        return self.request(
            "POST",
            "/api/v1/tools",
            json={
                "key": key,
                "name": name,
                "description": description,
                "operations": operations,
            },
        )

    def list_permissions(self) -> httpx.Response:
        return self.request("GET", "/api/v1/permissions")

    def put_permission(
        self,
        agent_id: str,
        tool_key: str,
        operation: str,
        scope: str,
        decision: str,
    ) -> httpx.Response:
        return self.request(
            "PUT",
            "/api/v1/permissions",
            json={
                "agent_id": str(agent_id),
                "tool_key": tool_key,
                "operation": operation,
                "scope": scope,
                "decision": decision,
            },
        )

    # --- Policy Gateway & Simulator (R2, R3) ---
    def gateway_execute(
        self,
        tool_key: str,
        operation: str,
        payload: dict[str, Any] | None = None,
        *,
        agent_key: str | None = None,
        omit_agent_key: bool = False,
    ) -> tuple[httpx.Response, float]:
        headers: dict[str, str] = {}
        if not omit_agent_key:
            key_to_use = self.agent_key if agent_key is None else agent_key
            if key_to_use is not None:
                headers["X-Agent-Key"] = key_to_use

        started = time.perf_counter()
        resp = self.request(
            "POST",
            "/api/v1/gateway/execute",
            headers=headers,
            json={
                "tool_key": tool_key,
                "operation": operation,
                "payload": payload if payload is not None else {},
            },
            include_bearer=False,
            include_agent_key=False,
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return resp, elapsed_ms

    def simulator_execute(
        self,
        agent_slug: str,
        tool_key: str,
        operation: str,
        payload: dict[str, Any] | None = None,
    ) -> httpx.Response:
        return self.request(
            "POST",
            "/api/v1/simulator/execute",
            json={
                "agent_slug": agent_slug,
                "tool_key": tool_key,
                "operation": operation,
                "payload": payload if payload is not None else {},
            },
        )

    def run_prompt_injection_demo(
        self,
        *,
        simulate_llm_down: bool = False,
        simulate_rpc_down: bool = False,
    ) -> httpx.Response:
        return self.request(
            "POST",
            "/api/v1/demo/prompt-injection",
            json={
                "simulate_llm_down": simulate_llm_down,
                "simulate_rpc_down": simulate_rpc_down,
            },
        )

    # --- Approvals (R2) ---
    def list_approvals(self, status: str | None = None) -> httpx.Response:
        params = {"status": status} if status is not None else None
        return self.request("GET", "/api/v1/approvals", params=params)

    def approve(self, approval_id: str, note: str | None = None) -> httpx.Response:
        body = {"note": note} if note is not None else {}
        return self.request("POST", f"/api/v1/approvals/{approval_id}/approve", json=body)

    def reject(self, approval_id: str, note: str | None = None) -> httpx.Response:
        body = {"note": note} if note is not None else {}
        return self.request("POST", f"/api/v1/approvals/{approval_id}/reject", json=body)

    # --- Alerts (R3) ---
    def list_alerts(self, acknowledged: str | bool | None = None) -> httpx.Response:
        params: dict[str, Any] | None = None
        if acknowledged is not None:
            if isinstance(acknowledged, bool):
                params = {"acknowledged": "true" if acknowledged else "false"}
            else:
                params = {"acknowledged": acknowledged}
        return self.request("GET", "/api/v1/alerts", params=params)

    def acknowledge_alert(self, alert_id: str) -> httpx.Response:
        return self.request("POST", f"/api/v1/alerts/{alert_id}/acknowledge")

    # --- Audit Logs & Chain Verification (R4) ---
    def list_audit_logs(
        self,
        *,
        agent: str | None = None,
        tool: str | None = None,
        decision: str | None = None,
        chain_status: str | None = None,
        q: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> httpx.Response:
        params: dict[str, Any] = {}
        if agent is not None:
            params["agent"] = agent
        if tool is not None:
            params["tool"] = tool
        if decision is not None:
            params["decision"] = decision
        if chain_status is not None:
            params["chain_status"] = chain_status
        if q is not None:
            params["q"] = q
        if limit is not None:
            params["limit"] = limit
        if offset is not None:
            params["offset"] = offset
        return self.request("GET", "/api/v1/audit/logs", params=params or None)

    def verify_log(self, log_id: str) -> httpx.Response:
        return self.request("GET", f"/api/v1/audit/logs/{log_id}/verify")

    def list_permission_changes(self) -> httpx.Response:
        return self.request("GET", "/api/v1/audit/permission-changes")

    def verify_permission_change(self, change_id: str) -> httpx.Response:
        return self.request("GET", f"/api/v1/audit/permission-changes/{change_id}/verify")

    def chain_status(self) -> httpx.Response:
        return self.request("GET", "/api/v1/audit/chain/status")

    def chain_retry(self) -> httpx.Response:
        return self.request("POST", "/api/v1/audit/chain/retry")

    # --- Polling Helper ---
    def wait_for_verification(
        self,
        target_id: str,
        *,
        record_type: Literal["REQUEST_LOG", "PERMISSION_CHANGE"] = "REQUEST_LOG",
        timeout: float = 10.0,
        poll_interval: float = 0.25,
        raise_on_timeout: bool = False,
    ) -> dict[str, Any]:
        """Poll `/verify` until status leaves `PENDING` or timeout expires."""
        deadline = time.monotonic() + timeout
        last_payload: dict[str, Any] = {}
        while True:
            resp = (
                self.verify_log(target_id)
                if record_type == "REQUEST_LOG"
                else self.verify_permission_change(target_id)
            )
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict):
                    last_payload = data
                    status = str(data.get("status", "")).upper()
                    if status and status != "PENDING":
                        return data
            if time.monotonic() >= deadline:
                if raise_on_timeout:
                    raise TimeoutError(
                        f"Timed out waiting for {record_type} {target_id} verification; "
                        f"last={last_payload!r}"
                    )
                return last_payload
            time.sleep(poll_interval)
