"""Tests for dynamic tool registration, permission updates, and ChainAnchorPort audit trail."""

import threading
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.chain.hashing import compute_permission_change_hash, derive_record_id_hex
from app.config import Settings
from app.db.models import Agent, AgentPermission, ChainRecord, PermissionChange, Tool
from app.main import create_app


def test_seeded_tools_and_r2_permission_matrix(
    client: TestClient, admin_headers: dict[str, str]
) -> None:
    """Seed creates the 3 built-in tools and exact 12 R2 permission matrix rules."""
    tools_resp = client.get("/api/v1/tools", headers=admin_headers)
    assert tools_resp.status_code == 200
    tools = {item["key"]: item for item in tools_resp.json()["items"]}
    assert set(tools.keys()) == {"customer_db", "finance_records", "email"}
    assert tools["customer_db"]["operations"] == ["read", "list"]
    assert tools["finance_records"]["operations"] == ["read", "list"]
    assert tools["email"]["operations"] == ["read", "send"]

    perms_resp = client.get("/api/v1/permissions", headers=admin_headers)
    assert perms_resp.status_code == 200
    matrix = {
        (p["agent_slug"], p["tool_key"], p["operation"], p["scope"]): p["decision"]
        for p in perms_resp.json()["items"]
    }
    assert matrix == {
        ("support_agent", "customer_db", "read", "*"): "ALLOW",
        ("support_agent", "customer_db", "list", "*"): "ALLOW",
        ("support_agent", "finance_records", "*", "*"): "BLOCK",
        ("support_agent", "email", "read", "*"): "ALLOW",
        ("support_agent", "email", "send", "internal"): "ALLOW",
        ("support_agent", "email", "send", "external"): "HOLD",
        ("finance_agent", "customer_db", "*", "*"): "BLOCK",
        ("finance_agent", "finance_records", "read", "*"): "ALLOW",
        ("finance_agent", "finance_records", "list", "*"): "ALLOW",
        ("finance_agent", "email", "read", "*"): "ALLOW",
        ("finance_agent", "email", "send", "internal"): "ALLOW",
        ("finance_agent", "email", "send", "external"): "HOLD",
    }


def test_register_dynamic_tool_and_assign_permissions(
    client: TestClient, db_session: Session, admin_headers: dict[str, str]
) -> None:
    """New tools and operations can be registered and assigned permissions with zero code edits."""
    create_tool = client.post(
        "/api/v1/tools",
        headers=admin_headers,
        json={
            "key": "inventory_api",
            "name": "Inventory API",
            "description": "Warehouse stock management tool",
            "operations": ["read", "reserve", "read", "release"],
        },
    )
    assert create_tool.status_code == 201
    tool_body = create_tool.json()["tool"]
    assert tool_body["key"] == "inventory_api"
    assert tool_body["is_builtin"] is False
    assert tool_body["operations"] == ["read", "reserve", "release"]

    # Duplicate tool key -> 409
    dup_tool = client.post(
        "/api/v1/tools",
        headers=admin_headers,
        json={
            "key": "inventory_api",
            "name": "Inventory API Duplicate",
            "operations": ["read"],
        },
    )
    assert dup_tool.status_code == 409

    support = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    assert support is not None

    perm_resp = client.put(
        "/api/v1/permissions",
        headers=admin_headers,
        json={
            "agent_id": str(support.id),
            "tool_key": "inventory_api",
            "operation": "reserve",
            "scope": "internal",
            "decision": "HOLD",
        },
    )
    assert perm_resp.status_code == 200
    assert perm_resp.json()["permission"]["decision"] == "HOLD"

    wildcard_resp = client.put(
        "/api/v1/permissions",
        headers=admin_headers,
        json={
            "agent_id": str(support.id),
            "tool_key": "inventory_api",
            "operation": "*",
            "scope": "external",
            "decision": "BLOCK",
        },
    )
    assert wildcard_resp.status_code == 200


def test_permission_upsert_validation_errors(
    client: TestClient, db_session: Session, admin_headers: dict[str, str]
) -> None:
    """Unregistered operations return 422; unknown agents/tools return 404."""
    support = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    assert support is not None

    bad_op = client.put(
        "/api/v1/permissions",
        headers=admin_headers,
        json={
            "agent_id": str(support.id),
            "tool_key": "customer_db",
            "operation": "drop_table",
            "scope": "*",
            "decision": "ALLOW",
        },
    )
    assert bad_op.status_code == 422

    missing_agent = client.put(
        "/api/v1/permissions",
        headers=admin_headers,
        json={
            "agent_id": str(uuid4()),
            "tool_key": "customer_db",
            "operation": "read",
            "scope": "*",
            "decision": "ALLOW",
        },
    )
    assert missing_agent.status_code == 404

    missing_tool = client.put(
        "/api/v1/permissions",
        headers=admin_headers,
        json={
            "agent_id": str(support.id),
            "tool_key": "nonexistent_tool",
            "operation": "read",
            "scope": "*",
            "decision": "ALLOW",
        },
    )
    assert missing_tool.status_code == 404


def test_permission_upsert_audit_trail_and_reproducible_canonical_hash(
    client: TestClient, db_session: Session, admin_headers: dict[str, str]
) -> None:
    """Permission updates atomically write PermissionChange, PENDING ChainRecord, and hash."""
    support = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    assert support is not None

    # Update existing rule: support_agent customer_db:read:* from ALLOW -> BLOCK
    update_resp = client.put(
        "/api/v1/permissions",
        headers=admin_headers,
        json={
            "agent_id": str(support.id),
            "tool_key": "customer_db",
            "operation": "read",
            "scope": "*",
            "decision": "BLOCK",
        },
    )
    assert update_resp.status_code == 200
    body = update_resp.json()
    change_id = body["permission_change"]["id"]
    assert body["permission_change"]["old_decision"] == "ALLOW"
    assert body["permission_change"]["new_decision"] == "BLOCK"
    assert body["chain_record"]["status"] == "PENDING"
    assert body["chain_record"]["record_type"] == "PERMISSION_CHANGE"

    db_session.expire_all()
    persisted_change = db_session.get(PermissionChange, change_id)
    assert persisted_change is not None

    recomputed = compute_permission_change_hash(
        change_id=persisted_change.id,
        actor_user_id=persisted_change.actor_user_id,
        actor_username=persisted_change.actor_username,
        change_type=persisted_change.change_type,
        agent_id=persisted_change.agent_id,
        agent_slug=persisted_change.agent_slug,
        tool_key=persisted_change.tool_key,
        operation=persisted_change.operation,
        scope=persisted_change.scope,
        old_decision=persisted_change.old_decision,
        new_decision=persisted_change.new_decision,
        created_at=persisted_change.created_at,
    )
    assert recomputed == persisted_change.canonical_hash

    persisted_chain = db_session.scalar(
        select(ChainRecord).where(
            ChainRecord.record_type == "PERMISSION_CHANGE",
            ChainRecord.target_id == persisted_change.id,
        )
    )
    assert persisted_chain is not None
    assert persisted_chain.record_id_hex == derive_record_id_hex(
        "PERMISSION_CHANGE", persisted_change.id
    )
    assert persisted_chain.payload_hash_hex == persisted_change.canonical_hash


def test_permissions_list_filters(
    client: TestClient, db_session: Session, admin_headers: dict[str, str]
) -> None:
    """GET /api/v1/permissions supports agent_id, agent_slug, and tool_key filters."""
    support = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    assert support is not None

    by_slug = client.get("/api/v1/permissions?agent_slug=support_agent", headers=admin_headers)
    assert by_slug.status_code == 200
    assert len(by_slug.json()["items"]) == 6
    assert all(item["agent_slug"] == "support_agent" for item in by_slug.json()["items"])

    by_tool = client.get(
        f"/api/v1/permissions?agent_id={support.id}&tool_key=email",
        headers=admin_headers,
    )
    assert by_tool.status_code == 200
    assert len(by_tool.json()["items"]) == 3
    assert all(item["tool_key"] == "email" for item in by_tool.json()["items"])


def test_permission_upsert_strips_whitespace_and_rejects_blank(
    client: TestClient, db_session: Session, admin_headers: dict[str, str]
) -> None:
    """PUT /api/v1/permissions strips surrounding whitespace, allows '*', and rejects blanks."""
    support = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    assert support is not None

    stripped_resp = client.put(
        "/api/v1/permissions",
        headers=admin_headers,
        json={
            "agent_id": str(support.id),
            "tool_key": " customer_db ",
            "operation": " read ",
            "scope": "*",
            "decision": "HOLD",
        },
    )
    assert stripped_resp.status_code == 200
    perm = stripped_resp.json()["permission"]
    assert perm["tool_key"] == "customer_db"
    assert perm["operation"] == "read"

    wildcard_resp = client.put(
        "/api/v1/permissions",
        headers=admin_headers,
        json={
            "agent_id": str(support.id),
            "tool_key": " customer_db ",
            "operation": " * ",
            "scope": "*",
            "decision": "ALLOW",
        },
    )
    assert wildcard_resp.status_code == 200
    assert wildcard_resp.json()["permission"]["operation"] == "*"

    for bad_payload in (
        {"tool_key": "   ", "operation": "read"},
        {"tool_key": "customer_db", "operation": "   "},
    ):
        blank_resp = client.put(
            "/api/v1/permissions",
            headers=admin_headers,
            json={
                "agent_id": str(support.id),
                "scope": "*",
                "decision": "ALLOW",
                **bad_payload,
            },
        )
        assert blank_resp.status_code == 422


def test_concurrent_create_tool_returns_single_201_and_conflicts_409(
    db_session: Session, admin_headers: dict[str, str], test_settings: Settings
) -> None:
    """Simultaneous POST /api/v1/tools with the same key returns 1x 201 and (N-1)x 409."""
    db_session.commit()
    app = create_app(settings=test_settings)
    workers = 6
    barrier = threading.Barrier(workers)

    def create_worker() -> int:
        tc = TestClient(app)
        barrier.wait(timeout=10)
        resp = tc.post(
            "/api/v1/tools",
            headers=admin_headers,
            json={
                "key": "concurrent_tool_key",
                "name": "Concurrent Tool",
                "description": "",
                "operations": ["read"],
            },
        )
        return resp.status_code

    with TestClient(app):
        with ThreadPoolExecutor(max_workers=workers) as pool:
            statuses = list(pool.map(lambda _: create_worker(), range(workers)))

    assert len(statuses) == workers
    assert statuses.count(201) == 1
    assert statuses.count(409) == workers - 1
    assert 500 not in statuses


def test_concurrent_upsert_permission_insert_and_update_audit_consistency(
    client: TestClient, db_session: Session, admin_headers: dict[str, str], test_settings: Settings
) -> None:
    """Concurrent PUT /api/v1/permissions inserts/updates return 200 with consistent audit chain."""
    create_tool = client.post(
        "/api/v1/tools",
        headers=admin_headers,
        json={
            "key": "concurrency_api",
            "name": "Concurrency API",
            "description": "",
            "operations": ["read", "write"],
        },
    )
    assert create_tool.status_code == 201
    support = db_session.scalar(select(Agent).where(Agent.slug == "support_agent"))
    tool = db_session.scalar(select(Tool).where(Tool.key == "concurrency_api"))
    assert support is not None
    assert tool is not None
    support_id = support.id
    tool_id = tool.id
    db_session.commit()

    app = create_app(settings=test_settings)
    decisions_batch_1 = ["ALLOW", "BLOCK", "HOLD", "ALLOW", "BLOCK", "HOLD"]
    decisions_batch_2 = ["HOLD", "ALLOW", "BLOCK", "HOLD", "ALLOW", "BLOCK"]

    def run_batch(decisions: list[str]) -> list[int]:
        barrier = threading.Barrier(len(decisions))

        def worker(decision: str) -> int:
            tc = TestClient(app)
            barrier.wait(timeout=10)
            resp = tc.put(
                "/api/v1/permissions",
                headers=admin_headers,
                json={
                    "agent_id": str(support_id),
                    "tool_key": "concurrency_api",
                    "operation": "write",
                    "scope": "internal",
                    "decision": decision,
                },
            )
            return resp.status_code

        with ThreadPoolExecutor(max_workers=len(decisions)) as pool:
            return list(pool.map(worker, decisions))

    with TestClient(app):
        statuses_1 = run_batch(decisions_batch_1)
        assert statuses_1 == [200] * len(decisions_batch_1)

        db_session.expire_all()
        perms_1 = list(
            db_session.scalars(
                select(AgentPermission).where(
                    AgentPermission.agent_id == support_id,
                    AgentPermission.tool_id == tool_id,
                    AgentPermission.operation == "write",
                    AgentPermission.scope == "internal",
                )
            )
        )
        assert len(perms_1) == 1

        changes_1 = list(
            db_session.scalars(
                select(PermissionChange)
                .where(
                    PermissionChange.agent_id == support_id,
                    PermissionChange.tool_key == "concurrency_api",
                    PermissionChange.operation == "write",
                    PermissionChange.scope == "internal",
                )
                .order_by(PermissionChange.created_at.asc())
            )
        )
        assert len(changes_1) == len(decisions_batch_1)
        assert changes_1[0].old_decision is None
        for idx in range(1, len(changes_1)):
            assert changes_1[idx].old_decision == changes_1[idx - 1].new_decision
        assert perms_1[0].decision == changes_1[-1].new_decision
        initial_decision_for_batch_2 = perms_1[0].decision
        db_session.commit()

        statuses_2 = run_batch(decisions_batch_2)
        assert statuses_2 == [200] * len(decisions_batch_2)

        db_session.expire_all()
        perms_2 = list(
            db_session.scalars(
                select(AgentPermission).where(
                    AgentPermission.agent_id == support_id,
                    AgentPermission.tool_id == tool_id,
                    AgentPermission.operation == "write",
                    AgentPermission.scope == "internal",
                )
            )
        )
        assert len(perms_2) == 1

        all_changes = list(
            db_session.scalars(
                select(PermissionChange)
                .where(
                    PermissionChange.agent_id == support_id,
                    PermissionChange.tool_key == "concurrency_api",
                    PermissionChange.operation == "write",
                    PermissionChange.scope == "internal",
                )
                .order_by(PermissionChange.created_at.asc())
            )
        )
        assert len(all_changes) == len(decisions_batch_1) + len(decisions_batch_2)
        batch_2_changes = all_changes[len(decisions_batch_1) :]
        assert batch_2_changes[0].old_decision == initial_decision_for_batch_2
        for idx in range(1, len(batch_2_changes)):
            assert batch_2_changes[idx].old_decision == batch_2_changes[idx - 1].new_decision
        assert perms_2[0].decision == batch_2_changes[-1].new_decision
