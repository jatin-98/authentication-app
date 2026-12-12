"""FastAPI application factory, exception handlers, and ASGI entrypoint."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from auth_service import __version__
from auth_service.config import Settings, get_settings
from auth_service.exceptions import AuthServiceError
from auth_service.middleware import SecurityHeadersMiddleware
from auth_service.repositories import (
    InMemoryTokenRevocationStore,
    InMemoryUserRepository,
    TokenRevocationStore,
    UserRepository,
)
from auth_service.routes import auth_router, health_router
from auth_service.schemas import ErrorResponse
from auth_service.security.jwt import JWTManager
from auth_service.security.keys import load_key_material
from auth_service.security.passwords import PasswordManager
from auth_service.services.auth_service import AuthService


def _register_exception_handlers(app: FastAPI) -> None:
    """Attach domain exception handlers returning consistent JSON errors."""

    @app.exception_handler(AuthServiceError)
    async def handle_auth_service_error(
        _request: Request,
        exc: AuthServiceError,
    ) -> JSONResponse:
        headers: dict[str, str] = {}
        if exc.status_code == 401:
            headers["WWW-Authenticate"] = 'Bearer error="invalid_token"'
        body = ErrorResponse(detail=exc.message, code=exc.error_code)
        return JSONResponse(
            status_code=exc.status_code,
            content=body.model_dump(),
            headers=headers,
        )


def create_app(
    settings: Settings | None = None,
    *,
    user_repo: UserRepository | None = None,
    revocation_store: TokenRevocationStore | None = None,
) -> FastAPI:
    """Create and configure a FastAPI authentication service instance."""
    resolved_settings = settings or get_settings()
    key_material = load_key_material(resolved_settings)
    password_manager = PasswordManager()
    jwt_manager = JWTManager(resolved_settings, key_material)
    resolved_user_repo = user_repo or InMemoryUserRepository()
    resolved_revocations = revocation_store or InMemoryTokenRevocationStore()
    auth_service = AuthService(
        settings=resolved_settings,
        user_repo=resolved_user_repo,
        revocation_store=resolved_revocations,
        password_manager=password_manager,
        jwt_manager=jwt_manager,
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.settings = resolved_settings
        application.state.key_material = key_material
        application.state.user_repo = resolved_user_repo
        application.state.revocation_store = resolved_revocations
        application.state.auth_service = auth_service
        yield

    app = FastAPI(
        title="Authentication Service & Sidecar",
        description="JWT-based authentication microservice and sidecar with JWKS & token rotation.",
        version=__version__,
        debug=resolved_settings.debug,
        lifespan=lifespan,
    )

    app.state.settings = resolved_settings
    app.state.key_material = key_material
    app.state.user_repo = resolved_user_repo
    app.state.revocation_store = resolved_revocations
    app.state.auth_service = auth_service

    app.add_middleware(SecurityHeadersMiddleware)
    if resolved_settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=resolved_settings.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        )

    _register_exception_handlers(app)
    app.include_router(health_router)
    app.include_router(auth_router)

    return app


app = create_app()
