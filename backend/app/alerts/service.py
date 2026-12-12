"""Alert listing/acknowledgement logic."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Alert, User


def _to_out(alert: Alert) -> dict:
    return {
        "id": alert.id,
        "request_log_id": alert.request_log_id,
        "agent_id": alert.agent_id,
        "agent_slug": alert.agent_slug,
        "severity": alert.severity,
        "alert_type": alert.alert_type,
        "title": alert.title,
        "summary": alert.summary,
        "acknowledged": alert.acknowledged,
        "acknowledged_at": alert.acknowledged_at,
        "created_at": alert.created_at,
    }


def list_alerts(db: Session, acknowledged: str | bool | None = None) -> list[dict]:
    stmt = select(Alert).order_by(Alert.created_at.desc())
    if acknowledged is not None:
        if isinstance(acknowledged, bool):
            val = acknowledged
        else:
            norm = str(acknowledged).strip().lower()
            if norm in {"true", "1", "yes", "ack", "acknowledged"}:
                val = True
            elif norm in {"false", "0", "no", "unack", "unacknowledged"}:
                val = False
            elif norm in {"all", "*"}:
                val = None
            else:
                val = None
        if val is not None:
            stmt = stmt.where(Alert.acknowledged == val)
    rows = list(db.scalars(stmt.limit(200)))
    return [_to_out(r) for r in rows]


def acknowledge_alert(db: Session, *, alert_id: UUID, actor: User) -> dict:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    if not alert.acknowledged:
        alert.acknowledged = True
        alert.acknowledged_by_user_id = actor.id
        alert.acknowledged_at = datetime.now(UTC)
        db.commit()
        db.refresh(alert)
    return {"alert": _to_out(alert)}
