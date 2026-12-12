"""FastAPI dependencies for JWT user authentication, RBAC, and agent API key auth."""

from typing import Annotated
from uuid import UUID

import jwt
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.security import (
    decode_access_token,
    extract_agent_key_prefix,
    verify_secret,
)
from app.config import Settings, get_settings
from app.db.models import Agent, User
from app.db.session import get_db

_bearer_scheme = HTTPBearer(auto_error=False)


def get_app_settings(request: Request) -> Settings:
    """Resolve Settings from FastAPI app.state or lazy cache."""
    app_settings = getattr(request.app.state, "settings", None)
    return app_settings if app_settings is not None else get_settings()


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> User:
    """Authenticate a dashboard user via Bearer JWT."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise _unauthorized("Missing or invalid bearer token")

    try:
        payload = decode_access_token(credentials.credentials, settings)
        subject = payload.get("sub")
        user_id = UUID(str(subject))
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        raise _unauthorized("Invalid or expired authentication token") from exc

    user = db.get(User, user_id)
    if user is None:
        raise _unauthorized("User not found")
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )
    return user


def require_admin(current_user: Annotated[User, Depends(get_current_user)]) -> User:
    """Enforce admin role for mutating endpoints (returns 403 for viewers)."""
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    return current_user


def get_authenticated_agent(
    db: Annotated[Session, Depends(get_db)],
    x_agent_key: Annotated[str | None, Header(alias="X-Agent-Key")] = None,
) -> Agent:
    """Authenticate an AI agent via `X-Agent-Key: ag_<12hex>_<48hex>`."""
    key_prefix = extract_agent_key_prefix(x_agent_key)
    if key_prefix is None or x_agent_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed agent API key",
        )

    agent = db.scalar(select(Agent).where(Agent.key_prefix == key_prefix))
    if agent is None or not verify_secret(x_agent_key.strip(), agent.api_key_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid agent API key",
        )

    # Check active status only AFTER verifying the credential hash to prevent enumeration.
    if not agent.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agent is disabled",
        )
    return agent
