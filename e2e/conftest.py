"""Root pytest fixtures for the AgentGuard opaque-box E2E suite."""

from __future__ import annotations

import os
from collections.abc import Iterator
from typing import Any

import pytest
from playwright.sync_api import Browser, Page, sync_playwright

from helpers.api import AgentGuardAPIClient
from helpers.browser import BrowserAuditSession, launch_chromium, new_audited_page
from helpers.chain import EVMVerifierClient
from helpers.config import E2ESettings
from helpers.db import AuditTamperDBClient
from helpers.harness import (
    ContractMockServer,
    LiveStackUnavailableError,
    assert_live_stack_reachable,
)
from helpers.llm import LocalOpenAIMockServer

_LIVE_MARKERS = frozenset({"tier1", "tier2", "tier3", "tier4", "browser"})


def pytest_runtest_setup(item: pytest.Item) -> None:
    """Ensure non-selftest tiers never run silently against ContractMockServer."""
    is_selftest = item.get_closest_marker("selftest") is not None
    if is_selftest:
        return
    if any(item.get_closest_marker(m) is not None for m in _LIVE_MARKERS):
        mode = os.environ.get("AGENTGUARD_E2E_MODE", "mock").strip().lower() or "mock"
        if mode != "live":
            pytest.skip(
                "Live-stack E2E tests require AGENTGUARD_E2E_MODE=live "
                "(never falls back to ContractMockServer)."
            )


@pytest.fixture(scope="session")
def e2e_settings() -> E2ESettings:
    """Loaded E2E environment settings."""
    return E2ESettings.from_env()


@pytest.fixture(scope="session")
def selftest_server() -> Iterator[ContractMockServer]:
    """In-memory HTTP contract mock used EXCLUSIVELY by `@pytest.mark.selftest`."""
    with ContractMockServer() as srv:
        yield srv


@pytest.fixture(scope="session")
def live_api(e2e_settings: E2ESettings) -> Iterator[AgentGuardAPIClient]:
    """Unauthenticated HTTP client bound to the real live AgentGuard stack."""
    if not e2e_settings.is_live:
        pytest.skip("Set AGENTGUARD_E2E_MODE=live to run live-stack API tests.")
    try:
        assert_live_stack_reachable(e2e_settings)
    except LiveStackUnavailableError as exc:
        pytest.fail(str(exc), pytrace=False)

    with AgentGuardAPIClient(
        e2e_settings.base_url,
        timeout=e2e_settings.request_timeout_seconds,
    ) as client:
        yield client


@pytest.fixture(scope="session")
def admin_api(
    e2e_settings: E2ESettings,
    live_api: AgentGuardAPIClient,
) -> Iterator[AgentGuardAPIClient]:
    """Authenticated administrator HTTP client against the live AgentGuard stack."""
    if not e2e_settings.admin_password:
        pytest.fail(
            "SEED_ADMIN_PASSWORD (or ADMIN_PASSWORD) must be set when AGENTGUARD_E2E_MODE=live.",
            pytrace=False,
        )
    client = AgentGuardAPIClient(
        e2e_settings.base_url,
        timeout=e2e_settings.request_timeout_seconds,
    )
    try:
        resp = client.login(e2e_settings.admin_user, e2e_settings.admin_password)
        if resp.status_code != 200:
            pytest.fail(
                f"Admin login failed ({resp.status_code}) for user {e2e_settings.admin_user!r}: "
                f"{resp.text}",
                pytrace=False,
            )
        yield client
    finally:
        client.close()


@pytest.fixture(scope="session")
def viewer_api(
    e2e_settings: E2ESettings,
    live_api: AgentGuardAPIClient,
) -> Iterator[AgentGuardAPIClient]:
    """Authenticated read-only viewer/auditor HTTP client against the live AgentGuard stack."""
    if not e2e_settings.viewer_password:
        pytest.fail(
            "SEED_VIEWER_PASSWORD (or VIEWER_PASSWORD) must be set when AGENTGUARD_E2E_MODE=live.",
            pytrace=False,
        )
    client = AgentGuardAPIClient(
        e2e_settings.base_url,
        timeout=e2e_settings.request_timeout_seconds,
    )
    try:
        resp = client.login(e2e_settings.viewer_user, e2e_settings.viewer_password)
        if resp.status_code != 200:
            pytest.fail(
                f"Viewer login failed ({resp.status_code}) for user {e2e_settings.viewer_user!r}: "
                f"{resp.text}",
                pytrace=False,
            )
        yield client
    finally:
        client.close()


@pytest.fixture()
def db_tamper(e2e_settings: E2ESettings) -> Iterator[AuditTamperDBClient]:
    """Pure-TCP psycopg tamper-injection client that always restores mutated rows on teardown."""
    if not e2e_settings.is_live:
        pytest.skip("Set AGENTGUARD_E2E_MODE=live to run PostgreSQL tamper tests.")
    client = AuditTamperDBClient(e2e_settings.pg_dsn)
    if not client.ping():
        pytest.fail(
            f"PostgreSQL unreachable over TCP at {e2e_settings.pg_dsn!r}",
            pytrace=False,
        )
    try:
        yield client
    finally:
        client.restore_all()


@pytest.fixture(scope="session")
def evm_client(
    e2e_settings: E2ESettings,
    admin_api: AgentGuardAPIClient,
) -> EVMVerifierClient:
    """Opaque-box `web3.py` client for `AgentGuardAudit.sol` verification."""
    contract_address = e2e_settings.eth_contract_address
    if not contract_address:
        resp = admin_api.chain_status()
        if resp.status_code == 200:
            payload: dict[str, Any] = resp.json()
            contract_address = str(payload.get("contract_address") or "")
    return EVMVerifierClient(e2e_settings.eth_rpc_url, contract_address)


@pytest.fixture()
def llm_mock(e2e_settings: E2ESettings) -> Iterator[LocalOpenAIMockServer]:
    """Controllable local OpenAI-compatible mock server for LLM outage/resilience tests."""
    with LocalOpenAIMockServer(port=e2e_settings.llm_mock_port) as srv:
        yield srv


@pytest.fixture(scope="session")
def browser_instance(e2e_settings: E2ESettings) -> Iterator[Browser]:
    """Session-scoped Playwright Chromium browser launched from local cache."""
    with sync_playwright() as p:
        browser = launch_chromium(
            p,
            headless=True,
            executable_path=e2e_settings.playwright_executable_path,
        )
        try:
            yield browser
        finally:
            browser.close()


@pytest.fixture()
def fresh_page(browser_instance: Browser) -> Iterator[Page]:
    """Function-scoped clean Playwright Page with `BrowserAuditSession` attached as `page.audit_session`."""
    context = browser_instance.new_context(
        viewport={"width": 1440, "height": 900},
        ignore_https_errors=True,
    )
    page, audit = new_audited_page(context)
    setattr(page, "audit_session", audit)
    try:
        yield page
    finally:
        context.close()


@pytest.fixture()
def audited_page(fresh_page: Page) -> tuple[Page, BrowserAuditSession]:
    """Convenience tuple `(page, audit_session)` backed by `fresh_page`."""
    audit: BrowserAuditSession = getattr(fresh_page, "audit_session")
    return fresh_page, audit
