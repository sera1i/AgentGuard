"""Application configuration loaded exclusively from environment variables or .env."""

from functools import lru_cache
from typing import Annotated, Any, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for AgentGuard without hardcoded secrets."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_env: Literal["dev", "test", "demo"] = "dev"
    demo_mode: bool = True
    cors_origins: Annotated[list[str], NoDecode] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    # Database (required via env / .env)
    database_url: str = Field(..., min_length=1)

    # JWT Auth (required via env / .env, no hardcoded fallback secret)
    jwt_secret: SecretStr = Field(..., min_length=16)
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = Field(default=480, ge=1)

    # LLM Investigator (defaults non-secret; key optional for mock/fallback mode)
    llm_mode: Literal["openai_compatible", "mock"] = "mock"
    llm_api_key: SecretStr | None = None
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: float = Field(default=5.0, gt=0)

    # Blockchain / Ethereum (Sepolia or local tester)
    eth_mode: Literal["tester", "rpc"] = "tester"
    eth_rpc_url: str | None = None
    eth_contract_address: str | None = None
    eth_backend_private_key: SecretStr | None = None
    eth_chain_id: int = 11155111

    # Seed user credentials (usernames non-secret; passwords required from env when seeding)
    seed_admin_user: str = "admin"
    seed_admin_password: SecretStr | None = None
    seed_viewer_user: str = "auditor"
    seed_viewer_password: SecretStr | None = None
    seed_support_agent_key: SecretStr | None = None
    seed_finance_agent_key: SecretStr | None = None

    @field_validator("database_url")
    @classmethod
    def reject_blank_database_url(cls, v: str) -> str:
        stripped = v.strip()
        if not stripped:
            raise ValueError("DATABASE_URL must not be blank")
        return stripped

    @field_validator("jwt_secret")
    @classmethod
    def reject_blank_jwt_secret(cls, v: SecretStr) -> SecretStr:
        stripped = v.get_secret_value().strip()
        if len(stripped) < 16:
            raise ValueError("JWT_SECRET must be at least 16 non-whitespace characters")
        return v

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: Any) -> list[str]:
        origins: list[str]
        if isinstance(v, str):
            raw = v.strip()
            if not raw:
                return []
            if raw.startswith("["):
                import json

                parsed = json.loads(raw)
                if not isinstance(parsed, list):
                    raise ValueError("CORS_ORIGINS JSON must be a list of origins")
                origins = [str(item).strip() for item in parsed if str(item).strip()]
            else:
                origins = [origin.strip() for origin in raw.split(",") if origin.strip()]
        elif isinstance(v, list):
            origins = [str(item).strip() for item in v if str(item).strip()]
        else:
            raise ValueError("CORS_ORIGINS must be a comma-separated string or list of origins")

        for origin in origins:
            if origin == "*" or origin.lower() == "null":
                raise ValueError("CORS_ORIGINS must not contain wildcard '*' or 'null'")
        return origins


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance loaded lazily on first call."""
    return Settings()
