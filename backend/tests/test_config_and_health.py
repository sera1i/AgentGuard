"""Tests for environment configuration, secret enforcement, and health endpoints."""

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.config import Settings
from app.main import create_app


def test_settings_requires_database_url_and_jwt_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings must reject missing or blank DATABASE_URL / JWT_SECRET without fallbacks."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("JWT_SECRET", raising=False)

    with pytest.raises(ValidationError):
        Settings(_env_file=None)

    with pytest.raises(ValidationError):
        Settings(_env_file=None, database_url="postgresql+psycopg://u:p@127.0.0.1:5432/db")

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            database_url="postgresql+psycopg://u:p@127.0.0.1:5432/db",
            jwt_secret="   too-short   ",
        )

    assert Settings.model_fields["jwt_secret"].is_required()
    assert Settings.model_fields["database_url"].is_required()
    assert Settings.model_fields["seed_admin_password"].default is None
    assert Settings.model_fields["seed_viewer_password"].default is None


def test_settings_parses_comma_separated_cors_origins() -> None:
    """Comma-separated CORS_ORIGINS strings parse cleanly into a list."""
    cfg = Settings(
        _env_file=None,
        database_url="postgresql+psycopg://u:p@127.0.0.1:5432/db",
        jwt_secret="a-test-secret-of-at-least-16-chars",
        cors_origins="http://localhost:5173, http://127.0.0.1:5173",
    )
    assert cfg.cors_origins == ["http://localhost:5173", "http://127.0.0.1:5173"]


def test_importing_main_does_not_eagerly_instantiate_settings(tmp_path: Path) -> None:
    """Importing app.main without env vars or .env must succeed cleanly."""
    clean_env = {k: v for k, v in os.environ.items() if k not in {"DATABASE_URL", "JWT_SECRET"}}
    proc = subprocess.run(
        [sys.executable, "-c", "import app.main; assert callable(app.main.create_app)"],
        cwd=str(tmp_path),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_health_endpoints_return_200_when_db_healthy(
    client: TestClient, test_settings: Settings
) -> None:
    """Both /health and /api/v1/health return 200 with DB and mode metadata."""
    for path in ("/health", "/api/v1/health"):
        resp = client.get(path)
        assert resp.status_code == 200
        assert resp.json() == {
            "status": "ok",
            "db": "ok",
            "chain_mode": test_settings.eth_mode,
            "llm_mode": test_settings.llm_mode,
        }


def test_health_endpoint_returns_503_on_db_error_without_secret_leakage(
    test_settings: Settings,
) -> None:
    """DB failures produce 503 degraded status without exposing connection credentials."""
    from app.db.session import get_db

    app = create_app(settings=test_settings)

    class BrokenSession:
        def execute(self, *_args, **_kwargs):
            raise OperationalError("SELECT 1", {}, Exception("connection refused"))

    def override_broken_db():
        yield BrokenSession()

    app.dependency_overrides[get_db] = override_broken_db

    with TestClient(app) as test_client:
        resp = test_client.get("/api/v1/health")
        assert resp.status_code == 503
        body = resp.json()
        assert body["status"] == "degraded"
        assert body["db"] == "error"
        assert test_settings.database_url not in resp.text


def test_lazy_asgi_app_attribute_resolves(monkeypatch: pytest.MonkeyPatch, test_settings: Settings):
    """Module __getattr__('app') returns a FastAPI instance lazily."""
    import app.main as main_mod

    monkeypatch.setenv("DATABASE_URL", test_settings.database_url)
    monkeypatch.setenv("JWT_SECRET", test_settings.jwt_secret.get_secret_value())
    resolved = main_mod.app
    assert isinstance(resolved, FastAPI)


def test_create_app_does_not_shadow_post_factory_routes_and_handles_spa_404(
    db_session: Session, test_settings: Settings
) -> None:
    """SPA fallback must not shadow post-factory routes or mask API/explicit 404 JSON."""
    app = create_app(settings=test_settings)

    @app.get("/_test/ping")
    def ping() -> dict[str, bool]:
        return {"pong": True}

    @app.get("/_test/explicit-404")
    def explicit_not_found() -> None:
        raise HTTPException(status_code=404, detail="Explicit 404")

    static_index = Path(__file__).resolve().parents[1] / "app" / "static" / "index.html"
    with TestClient(app) as tc:
        assert tc.get("/_test/ping").status_code == 200
        assert tc.get("/_test/ping").json() == {"pong": True}

        explicit = tc.get("/_test/explicit-404")
        assert explicit.status_code == 404
        assert explicit.json() == {"detail": "Explicit 404"}

        for missing_api in ("/api/v1/missing", "/api"):
            api_resp = tc.get(missing_api)
            assert api_resp.status_code == 404
            assert api_resp.json() == {"detail": "Not Found"}

        if static_index.is_file():
            for spa_path in ("/", "/overview"):
                spa_resp = tc.get(spa_path)
                assert spa_resp.status_code == 200
                assert "text/html" in spa_resp.headers["content-type"]

            assert tc.post("/overview").status_code == 404
            traversal = tc.get("/../config.py")
            assert "class Settings" not in traversal.text

    app_no_spa = create_app(settings=test_settings, include_spa=False)
    with TestClient(app_no_spa) as tc_no_spa:
        assert tc_no_spa.get("/overview").status_code == 404
        assert tc_no_spa.get("/overview").json() == {"detail": "Not Found"}


def test_live_uvicorn_tcp_binding_and_clean_shutdown(
    db_session: Session, test_settings: Settings
) -> None:
    """Live uvicorn --factory binds TCP, serves health/login, and exits cleanly on SIGTERM."""
    assert test_settings.seed_admin_password is not None
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    backend_dir = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["DATABASE_URL"] = test_settings.database_url
    env["JWT_SECRET"] = test_settings.jwt_secret.get_secret_value()
    env["SEED_ADMIN_PASSWORD"] = test_settings.seed_admin_password.get_secret_value()
    env["PYTHONPATH"] = str(backend_dir)

    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:create_app",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=str(backend_dir),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        base_url = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 15.0
        health_resp = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                health_resp = httpx.get(f"{base_url}/api/v1/health", timeout=1.0)
                if health_resp.status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.15)

        assert health_resp is not None and health_resp.status_code == 200
        assert health_resp.json()["db"] == "ok"

        login_resp = httpx.post(
            f"{base_url}/api/v1/auth/login",
            json={
                "username": test_settings.seed_admin_user,
                "password": test_settings.seed_admin_password.get_secret_value(),
            },
            timeout=5.0,
        )
        assert login_resp.status_code == 200
        assert "access_token" in login_resp.json()
    finally:
        proc.terminate()
        try:
            _stdout, stderr = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            _stdout, stderr = proc.communicate(timeout=5)
        assert proc.returncode in {0, -signal.SIGTERM}, stderr
        assert "Application shutdown complete." in stderr
