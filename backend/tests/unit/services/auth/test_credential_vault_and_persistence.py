from __future__ import annotations

import base64
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from app.db.database import create_database_engine, create_session_factory, initialize_database
from app.db.repositories.authentication_profile import SqlAlchemyCredentialStore
from app.models.authentication_profile import AuthenticationProfileRecord
from app.schemas.auth import (
    ApiKeyCredentialMetadata,
    AuthenticationProfile,
    AuthenticationType,
    AuthenticationValidationStatus,
)
from app.services.auth.credential_vault import CredentialVault
from app.services.auth.exceptions import (
    CredentialNotFoundError,
    CredentialValidationError,
    DuplicateCredentialError,
)


@pytest.fixture
def session_factory() -> Iterator[sessionmaker[Session]]:
    engine = create_database_engine("sqlite:///:memory:")
    initialize_database(engine)
    yield create_session_factory(engine)
    engine.dispose()


@pytest.fixture
def vault() -> CredentialVault:
    key = base64.b64encode(bytes(range(32))).decode("ascii")
    return CredentialVault(key)


@pytest.fixture
def profile() -> AuthenticationProfile:
    return AuthenticationProfile(
        id="profile-1",
        name="Primary API key",
        auth_type=AuthenticationType.API_KEY,
        credential_reference="secret:profile-1",
        credential_metadata=ApiKeyCredentialMetadata(
            key_name="X-API-Key",
            location="header",
            value="sensitive-api-key",
        ),
        validation_status=AuthenticationValidationStatus.VALID,
        expires_at=datetime.now(UTC) + timedelta(days=1),
        last_validated_at=datetime.now(UTC),
        scopes=["read"],
        description="Test profile",
    )


def test_vault_encrypts_and_decrypts_metadata(vault: CredentialVault) -> None:
    metadata = ApiKeyCredentialMetadata(
        key_name="X-API-Key",
        location="header",
        value="sensitive-api-key",
    )

    ciphertext = vault.encrypt_metadata(metadata)

    assert ciphertext is not None
    assert ciphertext.startswith("v1:")
    assert "sensitive-api-key" not in ciphertext
    assert vault.decrypt_metadata(ciphertext, AuthenticationType.API_KEY) == metadata


def test_vault_uses_a_random_nonce_for_each_encryption(vault: CredentialVault) -> None:
    metadata = ApiKeyCredentialMetadata(
        key_name="X-API-Key",
        location="header",
        value="sensitive-api-key",
    )

    first = vault.encrypt_metadata(metadata)
    second = vault.encrypt_metadata(metadata)

    assert first is not None
    assert second is not None
    assert first != second


def test_vault_rejects_tampered_ciphertext(vault: CredentialVault) -> None:
    ciphertext = vault.encrypt_metadata(
        ApiKeyCredentialMetadata(
            key_name="X-API-Key",
            location="header",
            value="sensitive-api-key",
        )
    )
    assert ciphertext is not None
    encrypted = bytearray(base64.b64decode(ciphertext[3:]))
    encrypted[-1] ^= 1
    corrupted = "v1:" + base64.b64encode(encrypted).decode("ascii")

    with pytest.raises(CredentialValidationError, match="could not be decrypted"):
        vault.decrypt_metadata(corrupted, AuthenticationType.API_KEY)


def test_vault_rejects_invalid_encryption_keys() -> None:
    with pytest.raises(CredentialValidationError, match="32 bytes"):
        CredentialVault(base64.b64encode(b"too short").decode("ascii"))


def test_sqlalchemy_store_crud_encrypts_metadata(
    session_factory: sessionmaker[Session],
    vault: CredentialVault,
    profile: AuthenticationProfile,
) -> None:
    store = SqlAlchemyCredentialStore(session_factory, vault)

    stored = store.store(profile)
    assert stored.id == profile.id
    assert store.exists(profile.id)

    with session_factory() as session:
        record = session.get(AuthenticationProfileRecord, profile.id)
        assert record is not None
        assert record.encrypted_credential_metadata is not None
        assert record.encrypted_credential_metadata.startswith("v1:")
        assert "sensitive-api-key" not in record.encrypted_credential_metadata

    retrieved = store.retrieve(profile.id)
    assert retrieved.credential_metadata == profile.credential_metadata
    assert retrieved.expires_at is not None
    assert retrieved.expires_at.tzinfo is not None

    updated = retrieved.model_copy(update={"name": "Updated key", "scopes": ["read", "write"]})
    store.update(updated)
    listed = store.list_profiles()
    assert len(listed) == 1
    assert listed[0].name == "Updated key"
    assert listed[0].scopes == ["read", "write"]
    assert listed[0].credential_metadata == profile.credential_metadata

    with pytest.raises(DuplicateCredentialError):
        store.store(profile)

    store.delete(profile.id)
    assert not store.exists(profile.id)
    with pytest.raises(CredentialNotFoundError):
        store.retrieve(profile.id)
    with pytest.raises(CredentialNotFoundError):
        store.delete(profile.id)


def test_sqlalchemy_store_persists_across_store_instances(
    tmp_path: Path,
    vault: CredentialVault,
    profile: AuthenticationProfile,
) -> None:
    database_path = tmp_path / "credentials.sqlite"
    database_url = f"sqlite:///{database_path.as_posix()}"

    first_engine = create_database_engine(database_url)
    initialize_database(first_engine)
    first_store = SqlAlchemyCredentialStore(create_session_factory(first_engine), vault)
    first_store.store(profile)
    first_engine.dispose()

    restarted_engine = create_database_engine(database_url)
    initialize_database(restarted_engine)
    restarted_store = SqlAlchemyCredentialStore(
        create_session_factory(restarted_engine),
        vault,
    )
    restored = restarted_store.retrieve(profile.id)

    assert restored.name == profile.name
    assert restored.credential_metadata == profile.credential_metadata
    assert restarted_store.exists(profile.id)
    restarted_engine.dispose()
