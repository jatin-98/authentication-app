"""Unit tests for repository and revocation store implementations."""

import time
from uuid import uuid4

import pytest

from auth_service.exceptions import UserAlreadyExistsError
from auth_service.repositories import (
    InMemoryTokenRevocationStore,
    InMemoryUserRepository,
    UserRecord,
)


async def test_user_repository_crud_and_uniqueness(
    user_repo: InMemoryUserRepository,
) -> None:
    """InMemoryUserRepository should enforce uniqueness and support lookups/updates."""
    uid = uuid4()
    record = UserRecord(
        id=uid,
        email="Alice@Example.com",
        username="Alice_User",
        password_hash="hash-1",
    )
    created = await user_repo.create(record)
    assert created.email == "alice@example.com"
    assert created.username == "alice_user"

    assert await user_repo.get_by_id(uid) is created
    assert await user_repo.get_by_id(uuid4()) is None
    assert await user_repo.get_by_identifier("ALICE@EXAMPLE.COM") is created
    assert await user_repo.get_by_identifier("alice_user") is created
    assert await user_repo.get_by_identifier("unknown") is None

    with pytest.raises(UserAlreadyExistsError, match="email"):
        await user_repo.create(
            UserRecord(
                id=uuid4(),
                email="alice@example.com",
                username="other_user",
                password_hash="hash-2",
            )
        )

    with pytest.raises(UserAlreadyExistsError, match="username"):
        await user_repo.create(
            UserRecord(
                id=uuid4(),
                email="other@example.com",
                username="alice_user",
                password_hash="hash-2",
            )
        )

    await user_repo.update_password_hash(uid, "hash-upgraded")
    updated = await user_repo.get_by_id(uid)
    assert updated is not None
    assert updated.password_hash == "hash-upgraded"
    await user_repo.update_password_hash(uuid4(), "ignored")

    await user_repo.set_active(uid, False)
    deactivated = await user_repo.get_by_id(uid)
    assert deactivated is not None
    assert deactivated.is_active is False
    await user_repo.set_active(uuid4(), False)


async def test_token_revocation_store_jti_family_and_pruning(
    revocation_store: InMemoryTokenRevocationStore,
) -> None:
    """Revocation store should track JTIs, refresh reuse, families, and prune expired items."""
    future = int(time.time()) + 300
    past = int(time.time()) - 10

    await revocation_store.revoke_jti("jti-active", future)
    await revocation_store.revoke_jti("jti-expired", past)

    assert await revocation_store.is_jti_revoked("jti-active") is True
    assert await revocation_store.is_jti_revoked("jti-expired") is False
    assert await revocation_store.is_jti_revoked("jti-never") is False

    assert await revocation_store.mark_refresh_token_used("ref-1", future) is True
    assert await revocation_store.mark_refresh_token_used("ref-1", future) is False

    await revocation_store.revoke_family("fam-1", future)
    await revocation_store.revoke_family("fam-expired", past)
    assert await revocation_store.is_family_revoked("fam-1") is True
    assert await revocation_store.is_family_revoked("fam-expired") is False
