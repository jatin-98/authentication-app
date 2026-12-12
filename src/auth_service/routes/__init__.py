"""API route modules."""

from auth_service.routes.auth import router as auth_router
from auth_service.routes.health import router as health_router

__all__ = ["auth_router", "health_router"]
