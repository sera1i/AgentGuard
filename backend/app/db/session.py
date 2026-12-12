"""SQLAlchemy engine and session management with lazy initialization."""

from collections.abc import Generator
from functools import lru_cache

from fastapi import Request
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings


def build_engine(database_url: str) -> Engine:
    """Create a synchronous SQLAlchemy engine configured for PostgreSQL."""
    return create_engine(database_url, pool_pre_ping=True, future=True)


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a sessionmaker bound to the supplied engine."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


@lru_cache
def _default_session_factory() -> sessionmaker[Session]:
    engine = build_engine(get_settings().database_url)
    return build_session_factory(engine)


def SessionLocal() -> Session:
    """Open a new SQLAlchemy session using the configured default settings."""
    return _default_session_factory()()


def get_db(request: Request) -> Generator[Session]:
    """FastAPI dependency yielding a DB session from app state or default factory."""
    session_factory = getattr(request.app.state, "session_factory", None)
    db = session_factory() if session_factory is not None else SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_db_health(db: Session) -> bool:
    """Return True if PostgreSQL answers SELECT 1, otherwise False."""
    try:
        db.execute(text("SELECT 1"))
        return True
    except SQLAlchemyError:
        return False
