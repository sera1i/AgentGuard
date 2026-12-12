"""Tests for agent registration, credential hashing/rotation, and X-Agent-Key auth."""

import re
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Annotated
from uuid import uuid4

from fastapi import Depends
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_authenticated_agent
from app.auth.security import verify_secret
from app.config import Settings
from app.db.models import Agent, ChainRecord, PermissionChange
from app.main import create_app


def test_create_agent_stores_argon2id_hash_and_returns_one_time_key(
    client: TestClient, db_session: Session, admin_headers: dict[str, str]
) -> None:
    """Creating an agent returns raw_credential once and stores only prefix + Argon2id hash."""
    resp = client.post(
        "/api/v1/agents",
        headers=admin_headers,
        json={
            "name": "Ops Triage Agent",
            "slug": "ops_triage",
            "description": "Handles operational incident triage",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    raw_cred = body["raw_credential"]
    assert re.match(r"^ag_[0-9a-f]{12}_[0-9a-f]{48}$", raw_cred)
    assert body["agent"]["slug"] == "ops_triage"
    assert body["agent"]["key_prefix"] == raw_cred[:15]
    assert "api_key_hash" not in body["agent"]

    db_agent = db_session.scalar(select(Agent).where(Agent.slug == "ops_triage"))
    assert db_agent is not None
    assert db_agent.api_key_hash.startswith("$argon2id$")
    assert db_agent.api_key_hash != raw_cred
    assert verify_secret(raw_cred, db_agent.api_key_hash) is True

    list_resp = client.get("/api/v1/agents", headers=admin_headers)
    assert list_resp.status_code == 200
    slugs = [item["slug"] for item in list_resp.json()["items"]]
    assert "ops_triage" in slugs
    for item in list_resp.json()["items"]:
        assert "api_key_hash" not in item
        assert "raw_credential" not in item


def test_create_agent_duplicate_slug_and_validation(
    client: TestClient, admin_headers: dict[str, str]
) -> None:
    """Duplicate agent slugs return 409; invalid slugs return 422."""
    dup_resp = client.post(
        "/api/v1/agents",
        headers=admin_headers,
        json={"name": "Support Clone", "slug": "support_agent", "description": ""},
    )
    assert dup_resp.status_code == 409

    bad_slug_resp = client.post(
        "/api/v1/agents",
        headers=admin_headers,
        json={"name": "Invalid", "slug": "Invalid Slug!", "description": ""},
    )
    assert bad_slug_resp.status_code == 422


def test_agent_key_auth_active_invalid_and_disabled_rejection(
    db_session: Session, admin_headers: dict[str, str], test_settings: Settings
) -> None:
    """X-Agent-Key rejects invalid keys with 401 and disabled agents with 403 after verify."""
    app = create_app(settings=test_settings)

    @app.get("/_test/agent-whoami")
    def whoami(agent: Annotated[Agent, Depends(get_authenticated_agent)]) -> dict[str, str]:
        return {"slug": agent.slug, "id": str(agent.id)}

    with TestClient(app) as tc:
        create_resp = tc.post(
            "/api/v1/agents",
            headers=admin_headers,
            json={"name": "Key Test Agent", "slug": "key_test_agent", "description": ""},
        )
        assert create_resp.status_code == 201
        agent_id = create_resp.json()["agent"]["id"]
        raw_cred = create_resp.json()["raw_credential"]
        prefix = create_resp.json()["agent"]["key_prefix"]

        # Valid key succeeds
        ok = tc.get("/_test/agent-whoami", headers={"X-Agent-Key": raw_cred})
        assert ok.status_code == 200
        assert ok.json()["slug"] == "key_test_agent"

        # Missing / malformed / unknown prefix / wrong secret -> 401
        assert tc.get("/_test/agent-whoami").status_code == 401
        assert (
            tc.get("/_test/agent-whoami", headers={"X-Agent-Key": "bad-format"}).status_code
            == 401
        )
        assert (
            tc.get(
                "/_test/agent-whoami",
                headers={"X-Agent-Key": f"ag_{'0' * 12}_{'a' * 48}"},
            ).status_code
            == 401
        )
        wrong_secret = f"{prefix}_{'f' * 48}"
        assert (
            tc.get("/_test/agent-whoami", headers={"X-Agent-Key": wrong_secret}).status_code
            == 401
        )

        # Disable agent -> valid key gets 403, wrong secret still gets 401 (no enumeration)
        disable_resp = tc.patch(
            f"/api/v1/agents/{agent_id}/status",
            headers=admin_headers,
            json={"is_active": False},
        )
        assert disable_resp.status_code == 200
        assert disable_resp.json()["agent"]["is_active"] is False

        assert tc.get("/_test/agent-whoami", headers={"X-Agent-Key": raw_cred}).status_code == 403
        assert (
            tc.get("/_test/agent-whoami", headers={"X-Agent-Key": wrong_secret}).status_code
            == 401
        )


def test_rotate_agent_credential_invalidates_old_key(
    test_settings: Settings, admin_headers: dict[str, str], db_session: Session
) -> None:
    """Rotating an agent credential revokes the previous key and activates the new one."""
    app = create_app(settings=test_settings)

    @app.get("/_test/agent-whoami")
    def whoami(agent: Annotated[Agent, Depends(get_authenticated_agent)]) -> dict[str, str]:
        return {"slug": agent.slug}

    with TestClient(app) as tc:
        created = tc.post(
            "/api/v1/agents",
            headers=admin_headers,
            json={"name": "Rotate Agent", "slug": "rotate_agent", "description": ""},
        ).json()
        agent_id = created["agent"]["id"]
        old_key = created["raw_credential"]

        rot_resp = tc.post(
            f"/api/v1/agents/{agent_id}/rotate-credential",
            headers=admin_headers,
        )
        assert rot_resp.status_code == 200
        new_key = rot_resp.json()["raw_credential"]
        assert new_key != old_key

        assert tc.get("/_test/agent-whoami", headers={"X-Agent-Key": old_key}).status_code == 401
        assert tc.get("/_test/agent-whoami", headers={"X-Agent-Key": new_key}).status_code == 200

        # Unknown agent -> 404
        assert (
            tc.post(
                f"/api/v1/agents/{uuid4()}/rotate-credential", headers=admin_headers
            ).status_code
            == 404
        )


def test_status_change_writes_permission_change_and_pending_chain_record(
    client: TestClient, db_session: Session, admin_headers: dict[str, str]
) -> None:
    """Disabling/enabling an agent atomically records PermissionChange and PENDING ChainRecord."""
    support = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    assert support is not None

    resp = client.patch(
        f"/api/v1/agents/{support.id}/status",
        headers=admin_headers,
        json={"is_active": False},
    )
    assert resp.status_code == 200
    change_id = resp.json()["permission_change_id"]

    perm_change = db_session.get(PermissionChange, change_id)
    assert perm_change is not None
    assert perm_change.change_type == "AGENT_STATUS_CHANGE"
    assert perm_change.old_decision == "ACTIVE"
    assert perm_change.new_decision == "DISABLED"
    assert perm_change.canonical_hash.startswith("0x")
    assert len(perm_change.canonical_hash) == 66

    chain_rec = db_session.scalar(
        select(ChainRecord).where(
            ChainRecord.record_type == "PERMISSION_CHANGE",
            ChainRecord.target_id == perm_change.id,
        )
    )
    assert chain_rec is not None
    assert chain_rec.status == "PENDING"
    assert chain_rec.payload_hash_hex == perm_change.canonical_hash


def test_concurrent_create_agent_returns_single_201_and_conflicts_409(
    db_session: Session, admin_headers: dict[str, str], test_settings: Settings
) -> None:
    """Simultaneous POST /api/v1/agents with the same slug returns 1x 201 and (N-1)x 409."""
    db_session.commit()
    app = create_app(settings=test_settings)
    workers = 6
    barrier = threading.Barrier(workers)

    def create_worker() -> int:
        tc = TestClient(app)
        barrier.wait(timeout=10)
        resp = tc.post(
            "/api/v1/agents",
            headers=admin_headers,
            json={"name": "Race Agent", "slug": "concurrent_agent_slug", "description": ""},
        )
        return resp.status_code

    with TestClient(app):
        with ThreadPoolExecutor(max_workers=workers) as pool:
            statuses = list(pool.map(lambda _: create_worker(), range(workers)))

    assert len(statuses) == workers
    assert statuses.count(201) == 1
    assert statuses.count(409) == workers - 1
    assert 500 not in statuses
