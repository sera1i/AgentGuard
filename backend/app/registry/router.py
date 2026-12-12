"""API routes for Agents, Tools, and Permissions management."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user, require_admin
from app.chain.port import ChainAnchorPort, PendingChainAnchorPort
from app.db.models import User
from app.db.session import get_db
from app.registry import service
from app.registry.schemas import (
    AgentCreateRequest,
    AgentCreateResponse,
    AgentListResponse,
    AgentOut,
    AgentRotateCredentialResponse,
    AgentStatusUpdateRequest,
    AgentStatusUpdateResponse,
    ChainRecordOut,
    PermissionChangeOut,
    PermissionListResponse,
    PermissionUpsertRequest,
    PermissionUpsertResponse,
    ToolCreateRequest,
    ToolCreateResponse,
    ToolListResponse,
    ToolOut,
)

router = APIRouter(prefix="/api/v1", tags=["registry"])


def _get_chain_port(request: Request) -> ChainAnchorPort:
    port = getattr(request.app.state, "chain_port", None)
    return port if port is not None else PendingChainAnchorPort()


@router.get("/agents", response_model=AgentListResponse)
def get_agents(
    _: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> AgentListResponse:
    agents = service.list_agents(db)
    return AgentListResponse(items=[AgentOut.model_validate(a) for a in agents])


@router.post("/agents", response_model=AgentCreateResponse, status_code=status.HTTP_201_CREATED)
def post_agent(
    body: AgentCreateRequest,
    _: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> AgentCreateResponse:
    agent, raw_credential = service.create_agent(db, body)
    return AgentCreateResponse(
        agent=AgentOut.model_validate(agent),
        raw_credential=raw_credential,
    )


@router.patch("/agents/{agent_id}/status", response_model=AgentStatusUpdateResponse)
def patch_agent_status(
    agent_id: UUID,
    body: AgentStatusUpdateRequest,
    request: Request,
    admin_user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> AgentStatusUpdateResponse:
    agent, perm_change = service.update_agent_status(
        db,
        agent_id=agent_id,
        is_active=body.is_active,
        actor=admin_user,
        chain_port=_get_chain_port(request),
    )
    return AgentStatusUpdateResponse(
        agent=AgentOut.model_validate(agent),
        permission_change_id=perm_change.id,
    )


@router.post(
    "/agents/{agent_id}/rotate-credential",
    response_model=AgentRotateCredentialResponse,
)
def post_rotate_agent_credential(
    agent_id: UUID,
    _: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> AgentRotateCredentialResponse:
    agent, raw_credential = service.rotate_agent_credential(db, agent_id=agent_id)
    return AgentRotateCredentialResponse(
        agent=AgentOut.model_validate(agent),
        raw_credential=raw_credential,
    )


@router.get("/tools", response_model=ToolListResponse)
def get_tools(
    _: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> ToolListResponse:
    tools = service.list_tools(db)
    return ToolListResponse(items=[ToolOut.model_validate(t) for t in tools])


@router.post("/tools", response_model=ToolCreateResponse, status_code=status.HTTP_201_CREATED)
def post_tool(
    body: ToolCreateRequest,
    _: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> ToolCreateResponse:
    tool = service.create_tool(db, body)
    return ToolCreateResponse(tool=ToolOut.model_validate(tool))


@router.get("/permissions", response_model=PermissionListResponse)
def get_permissions(
    _: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    agent_id: UUID | None = None,
    agent_slug: str | None = None,
    tool_key: str | None = None,
) -> PermissionListResponse:
    items = service.list_permissions(
        db,
        agent_id=agent_id,
        agent_slug=agent_slug,
        tool_key=tool_key,
    )
    return PermissionListResponse(items=items)


@router.put("/permissions", response_model=PermissionUpsertResponse)
def put_permission(
    body: PermissionUpsertRequest,
    request: Request,
    admin_user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> PermissionUpsertResponse:
    perm_out, perm_change, chain_record = service.upsert_permission(
        db,
        body=body,
        actor=admin_user,
        chain_port=_get_chain_port(request),
    )
    return PermissionUpsertResponse(
        permission=perm_out,
        permission_change=PermissionChangeOut.model_validate(perm_change),
        chain_record=ChainRecordOut.model_validate(chain_record),
    )
