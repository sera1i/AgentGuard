"""Simulator endpoint to execute actions as a selected agent (admin UI)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth.dependencies import require_admin
from app.chain.port import ChainAnchorPort, PendingChainAnchorPort
from app.db.models import User
from app.db.session import get_db
from app.gateway.schemas import SimulatorExecuteRequest, SimulatorExecuteResponse
from app.gateway.service import execute_gateway_request, get_agent_by_slug_or_404

router = APIRouter(prefix="/api/v1/simulator", tags=["simulator"])


def _get_chain_port(request: Request) -> ChainAnchorPort:
    port = getattr(request.app.state, "chain_port", None)
    return port if port is not None else PendingChainAnchorPort()


@router.post("/execute", response_model=SimulatorExecuteResponse)
def simulator_execute(
    body: SimulatorExecuteRequest,
    request: Request,
    _: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> SimulatorExecuteResponse:
    agent = get_agent_by_slug_or_404(db, body.agent_slug)
    http_status, payload = execute_gateway_request(
        db,
        agent=agent,
        tool_key=body.tool_key,
        operation=body.operation,
        payload=body.payload,
        chain_port=_get_chain_port(request),
    )
    return SimulatorExecuteResponse(gateway_http_status=http_status, **payload)
