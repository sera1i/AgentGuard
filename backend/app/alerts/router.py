"""Alert API routes."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.alerts.schemas import AlertAckResponse, AlertListResponse
from app.alerts.service import acknowledge_alert, list_alerts
from app.auth.dependencies import get_current_user, require_admin
from app.db.models import User
from app.db.session import get_db

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.get("", response_model=AlertListResponse)
def get_alerts(
    _: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    acknowledged: str | None = None,
) -> AlertListResponse:
    return AlertListResponse(items=list_alerts(db, acknowledged))


@router.post("/{alert_id}/acknowledge", response_model=AlertAckResponse)
def post_ack_alert(
    alert_id: UUID,
    admin: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> AlertAckResponse:
    return AlertAckResponse(**acknowledge_alert(db, alert_id=alert_id, actor=admin))
