"""Approvals API routes."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.approvals.schemas import (
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    ApprovalListResponse,
)
from app.approvals.service import decide_approval, list_approvals
from app.auth.dependencies import get_current_user, require_admin
from app.db.models import User
from app.db.session import get_db

router = APIRouter(prefix="/api/v1/approvals", tags=["approvals"])


@router.get("", response_model=ApprovalListResponse)
def get_approvals(
    _: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    status: str | None = None,
) -> ApprovalListResponse:
    return ApprovalListResponse(items=list_approvals(db, status))


@router.post("/{approval_id}/approve", response_model=ApprovalDecisionResponse)
def post_approve(
    approval_id: UUID,
    body: ApprovalDecisionRequest,
    admin: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> ApprovalDecisionResponse:
    result = decide_approval(db, approval_id=approval_id, approve=True, actor=admin, note=body.note)
    return ApprovalDecisionResponse(**result)


@router.post("/{approval_id}/reject", response_model=ApprovalDecisionResponse)
def post_reject(
    approval_id: UUID,
    body: ApprovalDecisionRequest,
    admin: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> ApprovalDecisionResponse:
    result = decide_approval(
        db, approval_id=approval_id, approve=False, actor=admin, note=body.note
    )
    return ApprovalDecisionResponse(**result)
