"""Business logic for Agent, Tool, and Permission registry mutations."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.auth.security import generate_agent_credential
from app.chain.hashing import compute_permission_change_hash
from app.chain.port import ChainAnchorPort, PendingChainAnchorPort
from app.db.models import (
    Agent,
    AgentPermission,
    ChainRecord,
    PermissionChange,
    Tool,
    User,
)
from app.registry.schemas import (
    AgentCreateRequest,
    AgentOut,
    PermissionOut,
    PermissionUpsertRequest,
    ToolCreateRequest,
)


def list_agents(db: Session) -> list[Agent]:
    """Return all registered agents ordered by creation timestamp and slug."""
    return list(db.scalars(select(Agent).order_by(Agent.created_at.asc(), Agent.slug.asc())))


def create_agent(db: Session, body: AgentCreateRequest) -> tuple[Agent, str]:
    """Register a new agent with a one-time Argon2id-hashed API credential."""
    existing = db.scalar(select(Agent).where(Agent.slug == body.slug))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Agent with slug '{body.slug}' already exists",
        )

    raw_credential, key_prefix, api_key_hash = generate_agent_credential()
    agent = Agent(
        id=uuid4(),
        name=body.name,
        slug=body.slug,
        description=body.description,
        is_active=True,
        key_prefix=key_prefix,
        api_key_hash=api_key_hash,
    )
    db.add(agent)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Agent with slug '{body.slug}' already exists",
        ) from exc
    db.refresh(agent)
    return agent, raw_credential


def update_agent_status(
    db: Session,
    *,
    agent_id: UUID,
    is_active: bool,
    actor: User,
    chain_port: ChainAnchorPort | None = None,
) -> tuple[Agent, PermissionChange]:
    """Enable or disable an agent and atomically enqueue a PERMISSION_CHANGE chain record."""
    agent = db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent '{agent_id}' not found",
        )

    now = datetime.now(UTC)
    old_status = "ACTIVE" if agent.is_active else "DISABLED"
    new_status = "ACTIVE" if is_active else "DISABLED"

    agent.is_active = is_active
    agent.updated_at = now

    change_id = uuid4()
    canonical_hash = compute_permission_change_hash(
        change_id=change_id,
        actor_user_id=actor.id,
        actor_username=actor.username,
        change_type="AGENT_STATUS_CHANGE",
        agent_id=agent.id,
        agent_slug=agent.slug,
        tool_key="__agent__",
        operation="status",
        scope="*",
        old_decision=old_status,
        new_decision=new_status,
        created_at=now,
    )
    perm_change = PermissionChange(
        id=change_id,
        actor_user_id=actor.id,
        actor_username=actor.username,
        change_type="AGENT_STATUS_CHANGE",
        agent_id=agent.id,
        agent_slug=agent.slug,
        tool_key="__agent__",
        operation="status",
        scope="*",
        old_decision=old_status,
        new_decision=new_status,
        canonical_hash=canonical_hash,
        created_at=now,
    )
    db.add(perm_change)
    db.flush()

    port = chain_port or PendingChainAnchorPort()
    port.enqueue_record(db, "PERMISSION_CHANGE", perm_change.id, perm_change.canonical_hash)

    db.commit()
    db.refresh(agent)
    db.refresh(perm_change)
    return agent, perm_change


def rotate_agent_credential(db: Session, *, agent_id: UUID) -> tuple[Agent, str]:
    """Replace an agent's API key with a freshly generated one-time credential."""
    agent = db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent '{agent_id}' not found",
        )

    raw_credential, key_prefix, api_key_hash = generate_agent_credential()
    agent.key_prefix = key_prefix
    agent.api_key_hash = api_key_hash
    agent.updated_at = datetime.now(UTC)
    db.commit()
    db.refresh(agent)
    return agent, raw_credential


def list_tools(db: Session) -> list[Tool]:
    """Return all registered tools ordered by builtin status and key."""
    return list(db.scalars(select(Tool).order_by(Tool.is_builtin.desc(), Tool.key.asc())))


def create_tool(db: Session, body: ToolCreateRequest) -> Tool:
    """Register a new tool and its supported operations without gateway code changes."""
    existing = db.scalar(select(Tool).where(Tool.key == body.key))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Tool with key '{body.key}' already exists",
        )

    tool = Tool(
        id=uuid4(),
        key=body.key,
        name=body.name,
        description=body.description,
        operations=body.operations,
        is_active=True,
        is_builtin=False,
    )
    db.add(tool)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Tool with key '{body.key}' already exists",
        ) from exc
    db.refresh(tool)
    return tool


def list_permissions(
    db: Session,
    *,
    agent_id: UUID | None = None,
    agent_slug: str | None = None,
    tool_key: str | None = None,
) -> list[PermissionOut]:
    """List agent permissions with optional filters by agent_id, agent_slug, or tool_key."""
    stmt = (
        select(AgentPermission)
        .options(joinedload(AgentPermission.agent), joinedload(AgentPermission.tool))
        .join(AgentPermission.agent)
        .join(AgentPermission.tool)
        .order_by(Agent.slug.asc(), Tool.key.asc(), AgentPermission.operation.asc())
    )
    if agent_id is not None:
        stmt = stmt.where(AgentPermission.agent_id == agent_id)
    if agent_slug is not None:
        stmt = stmt.where(Agent.slug == agent_slug)
    if tool_key is not None:
        stmt = stmt.where(Tool.key == tool_key)

    rows = list(db.scalars(stmt))
    return [
        PermissionOut(
            id=row.id,
            agent_id=row.agent_id,
            agent_slug=row.agent.slug,
            tool_key=row.tool.key,
            operation=row.operation,
            scope=row.scope,  # type: ignore[arg-type]
            decision=row.decision,  # type: ignore[arg-type]
            updated_at=row.updated_at,
        )
        for row in rows
    ]


def upsert_permission(
    db: Session,
    *,
    body: PermissionUpsertRequest,
    actor: User,
    chain_port: ChainAnchorPort | None = None,
) -> tuple[PermissionOut, PermissionChange, ChainRecord]:
    """Upsert a permission rule and atomically write PermissionChange + ChainRecord."""
    agent = db.scalar(select(Agent).where(Agent.id == body.agent_id).with_for_update())
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent '{body.agent_id}' not found",
        )

    tool = db.scalar(select(Tool).where(Tool.key == body.tool_key))
    if tool is None or not tool.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Tool '{body.tool_key}' not found or inactive",
        )

    if body.operation != "*" and body.operation not in tool.operations:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Operation '{body.operation}' is not registered on tool '{body.tool_key}'",
        )

    now = datetime.now(UTC)
    existing = db.scalar(
        select(AgentPermission).where(
            AgentPermission.agent_id == agent.id,
            AgentPermission.tool_id == tool.id,
            AgentPermission.operation == body.operation,
            AgentPermission.scope == body.scope,
        )
    )

    old_decision = existing.decision if existing is not None else None
    if existing is None:
        permission = AgentPermission(
            id=uuid4(),
            agent_id=agent.id,
            tool_id=tool.id,
            operation=body.operation,
            scope=body.scope,
            decision=body.decision,
            created_at=now,
            updated_at=now,
        )
        db.add(permission)
    else:
        permission = existing
        permission.decision = body.decision
        permission.updated_at = now

    change_id = uuid4()
    canonical_hash = compute_permission_change_hash(
        change_id=change_id,
        actor_user_id=actor.id,
        actor_username=actor.username,
        change_type="PERMISSION_UPDATE",
        agent_id=agent.id,
        agent_slug=agent.slug,
        tool_key=tool.key,
        operation=body.operation,
        scope=body.scope,
        old_decision=old_decision,
        new_decision=body.decision,
        created_at=now,
    )
    perm_change = PermissionChange(
        id=change_id,
        actor_user_id=actor.id,
        actor_username=actor.username,
        change_type="PERMISSION_UPDATE",
        agent_id=agent.id,
        agent_slug=agent.slug,
        tool_key=tool.key,
        operation=body.operation,
        scope=body.scope,
        old_decision=old_decision,
        new_decision=body.decision,
        canonical_hash=canonical_hash,
        created_at=now,
    )
    try:
        db.add(perm_change)
        db.flush()

        port = chain_port or PendingChainAnchorPort()
        chain_record = port.enqueue_record(
            db, "PERMISSION_CHANGE", perm_change.id, perm_change.canonical_hash
        )

        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Concurrent permission update conflict; please retry",
        ) from exc
    db.refresh(permission)
    db.refresh(perm_change)
    db.refresh(chain_record)

    perm_out = PermissionOut(
        id=permission.id,
        agent_id=agent.id,
        agent_slug=agent.slug,
        tool_key=tool.key,
        operation=permission.operation,
        scope=permission.scope,  # type: ignore[arg-type]
        decision=permission.decision,  # type: ignore[arg-type]
        updated_at=permission.updated_at,
    )
    return perm_out, perm_change, chain_record


def to_agent_out(agent: Agent) -> AgentOut:
    """Convert ORM Agent to public schema."""
    return AgentOut.model_validate(agent)
