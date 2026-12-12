"""Alert API schemas."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel


class AlertOut(BaseModel):
    id: UUID
    request_log_id: UUID | None = None
    agent_id: UUID | None = None
    agent_slug: str
    severity: str
    alert_type: str
    title: str
    summary: str
    acknowledged: bool
    acknowledged_at: datetime | None = None
    created_at: datetime


class AlertListResponse(BaseModel):
    items: list[AlertOut]


class AlertAckResponse(BaseModel):
    alert: AlertOut
