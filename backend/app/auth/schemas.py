"""Pydantic schemas for authentication endpoints."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    """Credentials payload for POST /api/v1/auth/login."""

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class UserOut(BaseModel):
    """Public user representation returned in auth responses."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    username: str
    role: Literal["admin", "viewer"]


class LoginResponse(BaseModel):
    """JWT login response."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    user: UserOut
