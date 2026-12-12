"""Argon2id credential hashing, agent API key generation, and HS256 JWT helpers."""

import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.config import Settings

_password_hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
_AGENT_KEY_RE = re.compile(r"^ag_([0-9a-f]{12})_([0-9a-f]{48})$")


def hash_secret(plain: str) -> str:
    """Hash a password or API credential using Argon2id."""
    return _password_hasher.hash(plain)


def verify_secret(plain: str, hashed: str) -> bool:
    """Verify a plaintext secret against an Argon2id hash without raising on mismatch."""
    if not plain or not hashed:
        return False
    try:
        return _password_hasher.verify(hashed, plain)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def generate_agent_credential() -> tuple[str, str, str]:
    """Generate a one-time agent API key (`ag_<12hex>_<48hex>`), prefix, and Argon2id hash."""
    prefix_id = secrets.token_hex(6)
    secret_part = secrets.token_hex(24)
    key_prefix = f"ag_{prefix_id}"
    raw_credential = f"{key_prefix}_{secret_part}"
    api_key_hash = hash_secret(raw_credential)
    return raw_credential, key_prefix, api_key_hash


def extract_agent_key_prefix(raw_key: str | None) -> str | None:
    """Validate `ag_<12hex>_<48hex>` format and return `ag_<12hex>`, or None if malformed."""
    if not raw_key:
        return None
    match = _AGENT_KEY_RE.match(raw_key.strip())
    if match is None:
        return None
    return f"ag_{match.group(1)}"


def create_access_token(
    *,
    user_id: UUID,
    username: str,
    role: str,
    settings: Settings,
) -> str:
    """Issue an HS256 JWT access token for an authenticated user."""
    now = datetime.now(UTC)
    exp = now + timedelta(minutes=settings.jwt_expire_minutes)
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(
        payload,
        settings.jwt_secret.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )


def decode_access_token(token: str, settings: Settings) -> dict[str, Any]:
    """Decode and validate an HS256 JWT access token."""
    return jwt.decode(
        token,
        settings.jwt_secret.get_secret_value(),
        algorithms=[settings.jwt_algorithm],
        options={"require": ["exp", "sub"]},
    )
