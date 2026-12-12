"""Idempotent PostgreSQL seed script for initial users, tools, agents, and R2 permissions."""

from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.security import (
    extract_agent_key_prefix,
    generate_agent_credential,
    hash_secret,
)
from app.config import Settings, get_settings
from app.db.models import Agent, AgentPermission, Tool, User
from app.db.session import SessionLocal


@dataclass(frozen=True)
class SeedToolSpec:
    key: str
    name: str
    description: str
    operations: list[str]


@dataclass(frozen=True)
class SeedAgentSpec:
    slug: str
    name: str
    description: str


@dataclass(frozen=True)
class SeedPermissionSpec:
    agent_slug: str
    tool_key: str
    operation: str
    scope: str
    decision: str


BUILTIN_TOOLS: tuple[SeedToolSpec, ...] = (
    SeedToolSpec(
        key="customer_db",
        name="Customer Database",
        description="Simulated CRM database containing dummy customer records.",
        operations=["read", "list"],
    ),
    SeedToolSpec(
        key="finance_records",
        name="Finance Records",
        description="Simulated financial ledger containing dummy payroll and invoice records.",
        operations=["read", "list"],
    ),
    SeedToolSpec(
        key="email",
        name="Email",
        description="Simulated internal and external email inbox and sender.",
        operations=["read", "send"],
    ),
)

BUILTIN_AGENTS: tuple[SeedAgentSpec, ...] = (
    SeedAgentSpec(
        slug="support_agent",
        name="Support Agent",
        description="Customer support assistant handling customer tickets and email replies.",
    ),
    SeedAgentSpec(
        slug="finance_agent",
        name="Finance Agent",
        description="Finance operations assistant handling ledger queries and vendor notices.",
    ),
)

INITIAL_PERMISSIONS: tuple[SeedPermissionSpec, ...] = (
    # Support agent initial R2 matrix
    SeedPermissionSpec("support_agent", "customer_db", "read", "*", "ALLOW"),
    SeedPermissionSpec("support_agent", "customer_db", "list", "*", "ALLOW"),
    SeedPermissionSpec("support_agent", "finance_records", "*", "*", "BLOCK"),
    SeedPermissionSpec("support_agent", "email", "read", "*", "ALLOW"),
    SeedPermissionSpec("support_agent", "email", "send", "internal", "ALLOW"),
    SeedPermissionSpec("support_agent", "email", "send", "external", "HOLD"),
    # Finance agent initial R2 matrix
    SeedPermissionSpec("finance_agent", "customer_db", "*", "*", "BLOCK"),
    SeedPermissionSpec("finance_agent", "finance_records", "read", "*", "ALLOW"),
    SeedPermissionSpec("finance_agent", "finance_records", "list", "*", "ALLOW"),
    SeedPermissionSpec("finance_agent", "email", "read", "*", "ALLOW"),
    SeedPermissionSpec("finance_agent", "email", "send", "internal", "ALLOW"),
    SeedPermissionSpec("finance_agent", "email", "send", "external", "HOLD"),
)


def _require_seed_password(secret: Any, env_var: str) -> str:
    if secret is None:
        raise ValueError(
            f"{env_var} must be configured in environment or .env before seeding users"
        )
    value = secret.get_secret_value().strip()
    if not value:
        raise ValueError(f"{env_var} must not be blank")
    return value


def _upsert_user(session: Session, *, username: str, role: str, raw_password: str | None) -> bool:
    existing = session.scalar(select(User).where(User.username == username))
    if existing is not None:
        return False
    if raw_password is None:
        raise ValueError(f"Password must be configured for seed user '{username}'")
    session.add(
        User(
            username=username,
            password_hash=hash_secret(raw_password),
            role=role,
            is_active=True,
        )
    )
    return True


def seed_database(session: Session, settings: Settings | None = None) -> dict[str, Any]:
    """Idempotently populate initial users, tools, agents, and R2 policy matrix."""
    cfg = settings or get_settings()

    admin_exists = session.scalar(select(User).where(User.username == cfg.seed_admin_user))
    viewer_exists = session.scalar(select(User).where(User.username == cfg.seed_viewer_user))

    admin_password = (
        _require_seed_password(cfg.seed_admin_password, "SEED_ADMIN_PASSWORD")
        if admin_exists is None
        else None
    )
    viewer_password = (
        _require_seed_password(cfg.seed_viewer_password, "SEED_VIEWER_PASSWORD")
        if viewer_exists is None
        else None
    )

    users_created = 0
    if _upsert_user(
        session, username=cfg.seed_admin_user, role="admin", raw_password=admin_password
    ):
        users_created += 1
    if _upsert_user(
        session, username=cfg.seed_viewer_user, role="viewer", raw_password=viewer_password
    ):
        users_created += 1

    tools_by_key: dict[str, Tool] = {}
    tools_created = 0
    for spec in BUILTIN_TOOLS:
        tool = session.scalar(select(Tool).where(Tool.key == spec.key))
        if tool is None:
            tool = Tool(
                key=spec.key,
                name=spec.name,
                description=spec.description,
                operations=list(spec.operations),
                is_active=True,
                is_builtin=True,
            )
            session.add(tool)
            tools_created += 1
        tools_by_key[spec.key] = tool

    agents_by_slug: dict[str, Agent] = {}
    agents_created = 0
    optional_keys = {
        "support_agent": cfg.seed_support_agent_key,
        "finance_agent": cfg.seed_finance_agent_key,
    }
    for spec in BUILTIN_AGENTS:
        agent = session.scalar(select(Agent).where(Agent.slug == spec.slug))
        if agent is None:
            configured_secret = optional_keys.get(spec.slug)
            if configured_secret is not None:
                raw_key = configured_secret.get_secret_value().strip()
                prefix = extract_agent_key_prefix(raw_key)
                if prefix is None:
                    raise ValueError(
                        f"Configured seed key for '{spec.slug}' must match ag_<12hex>_<48hex>"
                    )
                key_prefix = prefix
                api_key_hash = hash_secret(raw_key)
            else:
                _, key_prefix, api_key_hash = generate_agent_credential()

            agent = Agent(
                slug=spec.slug,
                name=spec.name,
                description=spec.description,
                is_active=True,
                key_prefix=key_prefix,
                api_key_hash=api_key_hash,
            )
            session.add(agent)
            agents_created += 1
        agents_by_slug[spec.slug] = agent

    session.flush()

    permissions_created = 0
    for perm_spec in INITIAL_PERMISSIONS:
        agent = agents_by_slug[perm_spec.agent_slug]
        tool = tools_by_key[perm_spec.tool_key]
        existing_perm = session.scalar(
            select(AgentPermission).where(
                AgentPermission.agent_id == agent.id,
                AgentPermission.tool_id == tool.id,
                AgentPermission.operation == perm_spec.operation,
                AgentPermission.scope == perm_spec.scope,
            )
        )
        if existing_perm is None:
            session.add(
                AgentPermission(
                    agent_id=agent.id,
                    tool_id=tool.id,
                    operation=perm_spec.operation,
                    scope=perm_spec.scope,
                    decision=perm_spec.decision,
                )
            )
            permissions_created += 1

    session.commit()
    return {
        "users_created": users_created,
        "tools_created": tools_created,
        "agents_created": agents_created,
        "permissions_created": permissions_created,
    }


def main() -> None:
    """CLI entrypoint for `python -m app.db.seed`."""
    with SessionLocal() as session:
        summary = seed_database(session)
    print(f"Seed complete: {summary}")


if __name__ == "__main__":
    main()
