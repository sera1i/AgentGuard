"""Environment configuration for the AgentGuard opaque-box E2E suite."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from eth_account import Account

_DEFAULT_E2E_ROOT = Path(__file__).resolve().parents[1]
_PG_SCHEME_RE = re.compile(r"^postgres(?:ql)?(?:\+\w+)?://", re.IGNORECASE)


def normalize_pg_dsn(database_url: str) -> str:
    """Normalize SQLAlchemy-style PostgreSQL URLs to plain libpq/psycopg DSNs."""
    return _PG_SCHEME_RE.sub("postgresql://", database_url.strip())


def _generate_ephemeral_private_key() -> str:
    key_hex = Account.create().key.hex()
    return key_hex if key_hex.startswith("0x") else f"0x{key_hex}"


@dataclass(frozen=True)
class E2ESettings:
    """Runtime settings for E2E helpers and fixtures."""

    mode: str = "mock"
    base_url: str = "http://127.0.0.1:8000"
    frontend_url: str = "http://127.0.0.1:8000"
    database_url: str = "postgresql+psycopg://agentguard:agentguard@127.0.0.1:5432/agentguard"
    eth_rpc_url: str = "http://127.0.0.1:8545"
    eth_contract_address: str = ""
    eth_non_backend_private_key: str = field(default_factory=_generate_ephemeral_private_key)
    admin_user: str = "admin"
    admin_password: str = ""
    viewer_user: str = "auditor"
    viewer_password: str = ""
    playwright_executable_path: str | None = None
    screenshot_dir: Path = field(default_factory=lambda: _DEFAULT_E2E_ROOT / "artifacts" / "screenshots")
    llm_mock_port: int = 0
    request_timeout_seconds: float = 15.0

    @property
    def is_live(self) -> bool:
        return self.mode == "live"

    @property
    def is_mock(self) -> bool:
        return self.mode == "mock"

    @property
    def pg_dsn(self) -> str:
        return normalize_pg_dsn(self.database_url)

    @classmethod
    def from_env(cls) -> E2ESettings:
        mode = os.environ.get("AGENTGUARD_E2E_MODE", "mock").strip().lower() or "mock"
        if mode not in {"mock", "live"}:
            raise ValueError(
                f"Invalid AGENTGUARD_E2E_MODE={mode!r}; expected 'mock' or 'live'."
            )

        base_url = os.environ.get("AGENTGUARD_BASE_URL", "http://127.0.0.1:8000").strip().rstrip("/")
        frontend_url = (
            os.environ.get("AGENTGUARD_FRONTEND_URL", "").strip().rstrip("/") or base_url
        )
        database_url = os.environ.get(
            "DATABASE_URL",
            "postgresql+psycopg://agentguard:agentguard@127.0.0.1:5432/agentguard",
        ).strip()
        eth_rpc_url = os.environ.get("ETH_RPC_URL", "http://127.0.0.1:8545").strip()
        eth_contract_address = os.environ.get("ETH_CONTRACT_ADDRESS", "").strip()
        non_backend_key = (
            os.environ.get("ETH_NON_BACKEND_PRIVATE_KEY", "").strip()
            or _generate_ephemeral_private_key()
        )
        admin_user = (
            os.environ.get("SEED_ADMIN_USER")
            or os.environ.get("ADMIN_USER")
            or "admin"
        ).strip()
        admin_password = (
            os.environ.get("SEED_ADMIN_PASSWORD")
            or os.environ.get("ADMIN_PASSWORD")
            or ""
        )
        viewer_user = (
            os.environ.get("SEED_VIEWER_USER")
            or os.environ.get("VIEWER_USER")
            or "auditor"
        ).strip()
        viewer_password = (
            os.environ.get("SEED_VIEWER_PASSWORD")
            or os.environ.get("VIEWER_PASSWORD")
            or ""
        )
        pw_path = os.environ.get("PLAYWRIGHT_EXECUTABLE_PATH", "").strip() or None
        raw_shot_dir = os.environ.get("E2E_SCREENSHOT_DIR", "").strip()
        screenshot_dir = (
            Path(raw_shot_dir).expanduser()
            if raw_shot_dir
            else _DEFAULT_E2E_ROOT / "artifacts" / "screenshots"
        )
        llm_mock_port_raw = os.environ.get("LLM_MOCK_PORT", "0").strip()
        llm_mock_port = int(llm_mock_port_raw) if llm_mock_port_raw else 0
        timeout_raw = os.environ.get("AGENTGUARD_E2E_TIMEOUT", "15.0").strip()
        request_timeout = float(timeout_raw) if timeout_raw else 15.0

        return cls(
            mode=mode,
            base_url=base_url,
            frontend_url=frontend_url,
            database_url=database_url,
            eth_rpc_url=eth_rpc_url,
            eth_contract_address=eth_contract_address,
            eth_non_backend_private_key=non_backend_key,
            admin_user=admin_user,
            admin_password=admin_password,
            viewer_user=viewer_user,
            viewer_password=viewer_password,
            playwright_executable_path=pw_path,
            screenshot_dir=screenshot_dir,
            llm_mock_port=llm_mock_port,
            request_timeout_seconds=request_timeout,
        )
