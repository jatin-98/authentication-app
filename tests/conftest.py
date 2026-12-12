"""Shared pytest fixtures for unit and integration tests."""

from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth_service.config import Settings
from auth_service.main import create_app
from auth_service.repositories import InMemoryTokenRevocationStore, InMemoryUserRepository
from auth_service.security.jwt import JWTManager
from auth_service.security.keys import KeyMaterial, load_key_material
from auth_service.security.passwords import PasswordManager
from auth_service.services.auth_service import AuthService


@pytest.fixture
def test_settings() -> Settings:
    """Provide isolated test settings using RS256 with ephemeral keys."""
    return Settings(
        environment="development",
        jwt_algorithm="RS256",
        jwt_issuer="test-auth-service",
        jwt_audience="test-microservices",
        jwt_access_token_expire_minutes=15,
        jwt_refresh_token_expire_days=7,
        jwt_leeway_seconds=0,
    )


@pytest.fixture
def key_material(test_settings: Settings) -> KeyMaterial:
    """Provide loaded KeyMaterial for test_settings."""
    return load_key_material(test_settings)


@pytest.fixture
def password_manager() -> PasswordManager:
    """Provide a PasswordManager instance."""
    return PasswordManager()


@pytest.fixture
def jwt_manager(test_settings: Settings, key_material: KeyMaterial) -> JWTManager:
    """Provide a JWTManager instance."""
    return JWTManager(test_settings, key_material)


@pytest.fixture
def user_repo() -> InMemoryUserRepository:
    """Provide a fresh in-memory user repository."""
    return InMemoryUserRepository()


@pytest.fixture
def revocation_store() -> InMemoryTokenRevocationStore:
    """Provide a fresh in-memory token revocation store."""
    return InMemoryTokenRevocationStore()


@pytest.fixture
def auth_service(
    test_settings: Settings,
    user_repo: InMemoryUserRepository,
    revocation_store: InMemoryTokenRevocationStore,
    password_manager: PasswordManager,
    jwt_manager: JWTManager,
) -> AuthService:
    """Provide a fully wired AuthService instance."""
    return AuthService(
        settings=test_settings,
        user_repo=user_repo,
        revocation_store=revocation_store,
        password_manager=password_manager,
        jwt_manager=jwt_manager,
    )


@pytest.fixture
def app(
    test_settings: Settings,
    user_repo: InMemoryUserRepository,
    revocation_store: InMemoryTokenRevocationStore,
) -> FastAPI:
    """Provide an isolated FastAPI app instance."""
    return create_app(
        settings=test_settings,
        user_repo=user_repo,
        revocation_store=revocation_store,
    )


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    """Provide a synchronous TestClient for HTTP endpoint testing."""
    with TestClient(app) as test_client:
        yield test_client
