"""Pytest fixtures backed by real PostgreSQL 18 and Alembic migrations."""

import os
import secrets
from collections.abc import Generator
from pathlib import Path

import pytest
from alembic.config import Config
from dotenv import load_dotenv
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from alembic import command

REPO_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(REPO_ROOT / ".env")

# Ensure test environment variables exist without hardcoding static secrets in source.
os.environ.setdefault(
    "DATABASE_URL",
    os.environ.get(
        "TEST_DATABASE_URL",
        "postgresql+psycopg://agentguard:agentguard@127.0.0.1:5432/agentguard",
    ),
)
os.environ.setdefault("JWT_SECRET", secrets.token_hex(24))
os.environ.setdefault("SEED_ADMIN_PASSWORD", secrets.token_urlsafe(16))
os.environ.setdefault("SEED_VIEWER_PASSWORD", secrets.token_urlsafe(16))

from app.config import Settings, get_settings  # noqa: E402
from app.db.seed import seed_database  # noqa: E402
from app.db.session import build_engine, build_session_factory  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture(scope="session")
def test_settings() -> Settings:
    """Return Settings instance configured for the real PostgreSQL test suite."""
    get_settings.cache_clear()
    return get_settings()


@pytest.fixture(scope="session", autouse=True)
def apply_migrations(test_settings: Settings) -> Generator[None]:
    """Ensure PostgreSQL schema is migrated to head once per test session."""
    alembic_cfg = Config(str(REPO_ROOT / "backend" / "alembic.ini"))
    alembic_cfg.set_main_option("sqlalchemy.url", test_settings.database_url)
    command.upgrade(alembic_cfg, "head")
    yield


@pytest.fixture(scope="session")
def db_engine(test_settings: Settings):
    """Session-scoped SQLAlchemy engine."""
    engine = build_engine(test_settings.database_url)
    yield engine
    engine.dispose()


@pytest.fixture
def db_session(db_engine, test_settings: Settings) -> Generator[Session]:
    """Cleanly truncate tables and seed baseline fixtures before each test."""
    session_factory = build_session_factory(db_engine)
    with session_factory() as session:
        session.execute(
            text(
                "TRUNCATE TABLE chain_records, alerts, approvals, permission_changes, "
                "request_logs, agent_permissions, tools, agents, users "
                "RESTART IDENTITY CASCADE"
            )
        )
        session.commit()
        seed_database(session, settings=test_settings)
        yield session


@pytest.fixture
def client(db_session: Session, test_settings: Settings) -> Generator[TestClient]:
    """FastAPI TestClient wired to the isolated PostgreSQL test database."""
    app = create_app(settings=test_settings)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def admin_token(client: TestClient, test_settings: Settings) -> str:
    """Bearer JWT for the seeded admin user."""
    assert test_settings.seed_admin_password is not None
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": test_settings.seed_admin_user,
            "password": test_settings.seed_admin_password.get_secret_value(),
        },
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


@pytest.fixture
def viewer_token(client: TestClient, test_settings: Settings) -> str:
    """Bearer JWT for the seeded read-only viewer/auditor user."""
    assert test_settings.seed_viewer_password is not None
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": test_settings.seed_viewer_user,
            "password": test_settings.seed_viewer_password.get_secret_value(),
        },
    )
    assert resp.status_code == 200
    return resp.json()["access_token"]


@pytest.fixture
def admin_headers(admin_token: str) -> dict[str, str]:
    """Authorization header for admin requests."""
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture
def viewer_headers(viewer_token: str) -> dict[str, str]:
    """Authorization header for viewer requests."""
    return {"Authorization": f"Bearer {viewer_token}"}
