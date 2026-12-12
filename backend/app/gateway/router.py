"""Gateway execute endpoint (agent-authenticated)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.auth.dependencies import get_authenticated_agent
from app.chain.port import ChainAnchorPort, PendingChainAnchorPort
from app.db.models import Agent
from app.db.session import get_db
from app.gateway.schemas import GatewayExecuteRequest, GatewayExecuteResponse
from app.gateway.service import execute_gateway_request

router = APIRouter(prefix="/api/v1/gateway", tags=["gateway"])


def _get_chain_port(request: Request) -> ChainAnchorPort:
    port = getattr(request.app.state, "chain_port", None)
    return port if port is not None else PendingChainAnchorPort()


@router.post("/execute", response_model=GatewayExecuteResponse)
def gateway_execute(
    body: GatewayExecuteRequest,
    request: Request,
    agent: Annotated[Agent, Depends(get_authenticated_agent)],
    db: Annotated[Session, Depends(get_db)],
) -> JSONResponse:
    http_status, payload = execute_gateway_request(
        db,
        agent=agent,
        tool_key=body.tool_key,
        operation=body.operation,
        payload=body.payload,
        chain_port=_get_chain_port(request),
    )
    return JSONResponse(status_code=http_status, content=payload)
