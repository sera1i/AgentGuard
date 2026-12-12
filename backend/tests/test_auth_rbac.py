"""Tests for Argon2id password hashing, JWT authentication, seed safety, and RBAC."""

import secrets
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.security import decode_access_token, hash_secret, verify_secret
from app.config import Settings
from app.db.models import Agent, User
from app.db.seed import seed_database


def test_argon2id_hashing_and_verification() -> None:
    """Passwords use Argon2id and invalid/malformed hashes fail safely."""
    hashed = hash_secret("correct-horse-battery-staple")
    assert hashed.startswith("$argon2id$")
    assert verify_secret("correct-horse-battery-staple", hashed) is True
    assert verify_secret("wrong-password", hashed) is False
    assert verify_secret("", hashed) is False
    assert verify_secret("anything", "not-an-argon2-hash") is False


def test_seed_requires_passwords_when_users_missing(
    db_session: Session, test_settings: Settings
) -> None:
    """Seeding fresh users without configured passwords must fail explicitly."""
    db_session.query(User).delete()
    db_session.commit()

    cfg_without_passwords = Settings(
        _env_file=None,
        database_url=test_settings.database_url,
        jwt_secret=test_settings.jwt_secret.get_secret_value(),
        seed_admin_password=None,
        seed_viewer_password=None,
    )
    with pytest.raises(ValueError, match="SEED_ADMIN_PASSWORD"):
        seed_database(db_session, settings=cfg_without_passwords)


def test_seed_is_idempotent_and_preserves_existing_agent_keys(
    db_session: Session, test_settings: Settings
) -> None:
    """Running seed_database again creates zero new rows and preserves existing agent keys."""
    support_before = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    assert support_before is not None
    prefix_before = support_before.key_prefix
    hash_before = support_before.api_key_hash

    summary = seed_database(db_session, settings=test_settings)
    assert summary == {
        "users_created": 0,
        "tools_created": 0,
        "agents_created": 0,
        "permissions_created": 0,
    }

    support_after = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    assert support_after is not None
    assert support_after.key_prefix == prefix_before
    assert support_after.api_key_hash == hash_before


def test_login_success_for_admin_and_viewer(client: TestClient, test_settings: Settings) -> None:
    """Both admin and viewer users receive valid JWT tokens and role payloads."""
    assert test_settings.seed_admin_password is not None
    assert test_settings.seed_viewer_password is not None

    admin_resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": test_settings.seed_admin_user,
            "password": test_settings.seed_admin_password.get_secret_value(),
        },
    )
    assert admin_resp.status_code == 200
    admin_body = admin_resp.json()
    assert admin_body["token_type"] == "bearer"
    assert admin_body["user"]["username"] == "admin"
    assert admin_body["user"]["role"] == "admin"

    viewer_resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": test_settings.seed_viewer_user,
            "password": test_settings.seed_viewer_password.get_secret_value(),
        },
    )
    assert viewer_resp.status_code == 200
    viewer_body = viewer_resp.json()
    assert viewer_body["user"]["username"] == "auditor"
    assert viewer_body["user"]["role"] == "viewer"


def test_login_rejects_invalid_credentials_with_401(
    client: TestClient, test_settings: Settings
) -> None:
    """Wrong password and nonexistent username both return 401."""
    bad_pw = client.post(
        "/api/v1/auth/login",
        json={"username": test_settings.seed_admin_user, "password": "definitely-wrong"},
    )
    assert bad_pw.status_code == 401

    unknown_user = client.post(
        "/api/v1/auth/login",
        json={"username": "no_such_user", "password": "password123"},
    )
    assert unknown_user.status_code == 401


def test_login_rejects_disabled_user_with_403(
    client: TestClient, db_session: Session, test_settings: Settings
) -> None:
    """Inactive users receive 403 even with correct credentials."""
    assert test_settings.seed_viewer_password is not None
    viewer = db_session.scalar(select(User).where(User.username == test_settings.seed_viewer_user))
    assert viewer is not None
    viewer.is_active = False
    db_session.commit()

    resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": test_settings.seed_viewer_user,
            "password": test_settings.seed_viewer_password.get_secret_value(),
        },
    )
    assert resp.status_code == 403


def test_auth_me_token_validation(
    client: TestClient, admin_headers: dict[str, str], test_settings: Settings
) -> None:
    """GET /api/v1/auth/me enforces valid non-expired HS256 bearer tokens."""
    ok_resp = client.get("/api/v1/auth/me", headers=admin_headers)
    assert ok_resp.status_code == 200
    assert ok_resp.json()["username"] == "admin"
    assert ok_resp.json()["role"] == "admin"

    assert client.get("/api/v1/auth/me").status_code == 401
    assert (
        client.get(
            "/api/v1/auth/me",
            headers={"Authorization": "Bearer invalid.jwt.token"},
        ).status_code
        == 401
    )

    # Expired token -> 401
    expired_payload = {
        "sub": ok_resp.json()["id"],
        "username": "admin",
        "role": "admin",
        "iat": int((datetime.now(UTC) - timedelta(hours=2)).timestamp()),
        "exp": int((datetime.now(UTC) - timedelta(hours=1)).timestamp()),
    }
    expired_token = jwt.encode(
        expired_payload,
        test_settings.jwt_secret.get_secret_value(),
        algorithm=test_settings.jwt_algorithm,
    )
    assert (
        client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {expired_token}"},
        ).status_code
        == 401
    )

    # Wrong signing secret -> 401
    wrong_sig_token = jwt.encode(expired_payload, secrets.token_hex(24), algorithm="HS256")
    assert (
        client.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {wrong_sig_token}"}
        ).status_code
        == 401
    )


def test_rbac_viewer_read_only_and_unauthenticated_401(
    client: TestClient, db_session: Session, viewer_headers: dict[str, str]
) -> None:
    """Viewer can read registry endpoints (200) but gets 403 on all mutations; unauth gets 401."""
    support = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    assert support is not None

    for path in ("/api/v1/agents", "/api/v1/tools", "/api/v1/permissions"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers=viewer_headers).status_code == 200

    mutations = [
        ("POST", "/api/v1/agents", {"name": "Blocked", "slug": "blocked_agent", "description": ""}),
        ("PATCH", f"/api/v1/agents/{support.id}/status", {"is_active": False}),
        ("POST", f"/api/v1/agents/{support.id}/rotate-credential", None),
        (
            "POST",
            "/api/v1/tools",
            {"key": "new_tool", "name": "New Tool", "description": "", "operations": ["read"]},
        ),
        (
            "PUT",
            "/api/v1/permissions",
            {
                "agent_id": str(support.id),
                "tool_key": "customer_db",
                "operation": "read",
                "scope": "*",
                "decision": "BLOCK",
            },
        ),
    ]

    for method, path, payload in mutations:
        unauth_resp = client.request(method, path, json=payload)
        assert unauth_resp.status_code == 401, f"{method} {path} should return 401 without auth"

        viewer_resp = client.request(method, path, json=payload, headers=viewer_headers)
        assert viewer_resp.status_code == 403, f"{method} {path} should return 403 for viewer"


def test_jwt_missing_required_claims_rejected_with_401(
    client: TestClient, admin_headers: dict[str, str], test_settings: Settings
) -> None:
    """Validly signed JWTs missing exp or sub claims must be rejected with 401."""
    me_resp = client.get("/api/v1/auth/me", headers=admin_headers)
    assert me_resp.status_code == 200
    user_id = me_resp.json()["id"]

    now = datetime.now(UTC)
    secret = test_settings.jwt_secret.get_secret_value()
    alg = test_settings.jwt_algorithm

    no_exp_token = jwt.encode(
        {"sub": user_id, "username": "admin", "role": "admin", "iat": int(now.timestamp())},
        secret,
        algorithm=alg,
    )
    no_sub_token = jwt.encode(
        {
            "username": "admin",
            "role": "admin",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(hours=1)).timestamp()),
        },
        secret,
        algorithm=alg,
    )

    for token in (no_exp_token, no_sub_token):
        with pytest.raises(jwt.MissingRequiredClaimError):
            decode_access_token(token, test_settings)
        resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 401
