"""Audit and verification API routes."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.audit.schemas import (
    AuditLogListResponse,
    ChainStatusResponse,
    ComplianceSummaryResponse,
    PermissionChangeListResponse,
    VerifyResponse,
)
from app.audit.service import (
    get_chain_status,
    get_compliance_summary,
    list_permission_changes,
    list_request_logs,
    retry_failed_chain_records,
    verify_record,
)
from app.auth.dependencies import get_current_user, require_admin
from app.db.models import User
from app.db.session import get_db

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


@router.get("/logs", response_model=AuditLogListResponse)
def get_audit_logs(
    _: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    agent: str | None = None,
    tool: str | None = None,
    decision: str | None = None,
    chain_status: str | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> AuditLogListResponse:
    return AuditLogListResponse(
        items=list_request_logs(
            db,
            agent=agent,
            tool=tool,
            decision=decision,
            chain_status=chain_status,
            q=q,
            limit=limit,
            offset=offset,
        )
    )


@router.get("/logs/{log_id}/verify", response_model=VerifyResponse)
def get_verify_log(
    log_id: UUID,
    _: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> VerifyResponse:
    return VerifyResponse(**verify_record(db, record_type="REQUEST_LOG", target_id=log_id))


@router.get("/permission-changes", response_model=PermissionChangeListResponse)
def get_permission_changes(
    _: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> PermissionChangeListResponse:
    return PermissionChangeListResponse(items=list_permission_changes(db))


@router.get("/permission-changes/{change_id}/verify", response_model=VerifyResponse)
def get_verify_permission_change(
    change_id: UUID,
    _: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> VerifyResponse:
    return VerifyResponse(**verify_record(db, record_type="PERMISSION_CHANGE", target_id=change_id))


@router.get("/chain/status", response_model=ChainStatusResponse)
def get_chain_status_route(
    _: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> ChainStatusResponse:
    return ChainStatusResponse(**get_chain_status(db))


@router.post("/chain/retry")
def post_chain_retry(
    _: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    return retry_failed_chain_records(db)


@router.get("/compliance-summary", response_model=ComplianceSummaryResponse)
def get_compliance_summary_route(
    _: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> ComplianceSummaryResponse:
    return ComplianceSummaryResponse(**get_compliance_summary(db))
