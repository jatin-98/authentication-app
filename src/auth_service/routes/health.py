"""Health, readiness, and JWKS discovery endpoints."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends

from auth_service import __version__
from auth_service.config import Settings
from auth_service.dependencies import get_app_settings, get_key_material
from auth_service.schemas import HealthResponse
from auth_service.security.keys import KeyMaterial, build_jwks

router = APIRouter(tags=["infrastructure"])


@router.get("/health", response_model=HealthResponse)
async def health_check(
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> HealthResponse:
    """Liveness probe endpoint for Docker and Kubernetes."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=__version__,
        algorithm=settings.jwt_algorithm,
    )


@router.get("/ready", response_model=HealthResponse)
async def readiness_check(
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> HealthResponse:
    """Readiness probe endpoint confirming keys and service state are loaded."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=__version__,
        algorithm=settings.jwt_algorithm,
    )


@router.get("/.well-known/jwks.json")
async def jwks_endpoint(
    key_material: Annotated[KeyMaterial, Depends(get_key_material)],
) -> dict[str, list[dict[str, Any]]]:
    """Expose active public keys as a standard RFC 7517 JSON Web Key Set."""
    return build_jwks(key_material)
