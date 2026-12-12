"""FastAPI application factory, health checks, CORS, and lazy ASGI entrypoint."""

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Request, Response, status
from fastapi.exception_handlers import http_exception_handler
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.alerts.router import router as alerts_router
from app.approvals.router import router as approvals_router
from app.audit.router import router as audit_router
from app.auth.router import router as auth_router
from app.chain.port import ChainAnchorPort, PendingChainAnchorPort
from app.config import Settings, get_settings
from app.db.session import build_engine, build_session_factory, check_db_health, get_db
from app.gateway.router import router as gateway_router
from app.registry.router import router as registry_router
from app.simulator.demo_router import router as demo_router
from app.simulator.router import router as simulator_router


def create_app(
    settings: Settings | None = None,
    chain_port: ChainAnchorPort | None = None,
    *,
    include_spa: bool = True,
) -> FastAPI:
    """Create and configure the AgentGuard FastAPI application."""
    resolved_settings = settings or get_settings()
    engine = build_engine(resolved_settings.database_url)
    session_factory = build_session_factory(engine)
    resolved_chain_port = chain_port or PendingChainAnchorPort()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        yield
        app_engine = getattr(application.state, "engine", None)
        if app_engine is not None:
            app_engine.dispose()

    application = FastAPI(
        title="AgentGuard API",
        version="0.1.0",
        description="Security gateway for AI agents with rule-based policy and audit anchoring.",
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    application.state.engine = engine
    application.state.session_factory = session_factory
    application.state.chain_port = resolved_chain_port

    application.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Agent-Key"],
    )

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'",
        )
        return response

    @application.get("/health", tags=["health"])
    @application.get("/api/v1/health", tags=["health"])
    def health_check(request: Request, db: Annotated[Session, Depends(get_db)]) -> JSONResponse:
        app_settings: Settings = request.app.state.settings
        db_ok = check_db_health(db)
        if not db_ok:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "status": "degraded",
                    "db": "error",
                    "chain_mode": app_settings.eth_mode,
                    "llm_mode": app_settings.llm_mode,
                },
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "ok",
                "db": "ok",
                "chain_mode": app_settings.eth_mode,
                "llm_mode": app_settings.llm_mode,
            },
        )

    application.include_router(auth_router)
    application.include_router(registry_router)
    application.include_router(gateway_router)
    application.include_router(simulator_router)
    application.include_router(demo_router)
    application.include_router(approvals_router)
    application.include_router(audit_router)
    application.include_router(alerts_router)
    static_dir = Path(__file__).resolve().parent / "static"
    index_file = static_dir / "index.html"
    if include_spa and static_dir.is_dir() and index_file.is_file():
        static_root = static_dir.resolve()
        application.mount("/static", StaticFiles(directory=static_dir), name="static")

        @application.get("/", include_in_schema=False)
        def spa_root() -> FileResponse:
            return FileResponse(index_file)

        @application.exception_handler(StarletteHTTPException)
        async def spa_or_http_exception_handler(
            request: Request, exc: StarletteHTTPException
        ) -> Response:
            if (
                exc.status_code == status.HTTP_404_NOT_FOUND
                and request.scope.get("route") is None
                and request.method in {"GET", "HEAD"}
                and request.url.path != "/api"
                and not request.url.path.startswith("/api/")
                and request.url.path != "/health"
                and not request.url.path.startswith("/static/")
            ):
                rel = request.url.path.lstrip("/")
                if rel:
                    candidate = (static_dir / rel).resolve()
                    if candidate.is_relative_to(static_root) and candidate.is_file():
                        return FileResponse(candidate)
                return FileResponse(index_file)
            return await http_exception_handler(request, exc)

    return application


_cached_app: FastAPI | None = None


def __getattr__(name: str) -> FastAPI:
    """Lazily create the ASGI app on attribute access (`uvicorn app.main:app`)."""
    global _cached_app
    if name == "app":
        if _cached_app is None:
            _cached_app = create_app()
        return _cached_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
