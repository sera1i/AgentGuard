"""Authentication, Argon2id hashing, JWT, and RBAC dependencies."""

from app.auth.dependencies import (
    get_authenticated_agent,
    get_current_user,
    require_admin,
)
from app.auth.router import router as auth_router
from app.auth.security import (
    create_access_token,
    decode_access_token,
    extract_agent_key_prefix,
    generate_agent_credential,
    hash_secret,
    verify_secret,
)

__all__ = [
    "auth_router",
    "create_access_token",
    "decode_access_token",
    "extract_agent_key_prefix",
    "generate_agent_credential",
    "get_authenticated_agent",
    "get_current_user",
    "hash_secret",
    "require_admin",
    "verify_secret",
]
