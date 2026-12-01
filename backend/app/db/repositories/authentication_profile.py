"""SQLAlchemy-backed credential profile storage."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.models.authentication_profile import AuthenticationProfileRecord
from app.schemas.auth import (
    AuthenticationProfile,
    AuthenticationType,
    AuthenticationValidationStatus,
)
from app.services.auth.credential_store import CredentialStore
from app.services.auth.credential_vault import CredentialVault
from app.services.auth.exceptions import (
    CredentialNotFoundError,
    CredentialValidationError,
    DuplicateCredentialError,
)


class SqlAlchemyCredentialStore(CredentialStore):
    """Persist profiles in SQLAlchemy with encrypted credential metadata."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        vault: CredentialVault,
    ) -> None:
        self._session_factory = session_factory
        self._vault = vault

    def store(self, profile: AuthenticationProfile) -> AuthenticationProfile:
        """Store a new profile or raise when its identifier already exists."""
        self._validate_profile(profile)
        with self._session_factory() as session:
            if session.get(AuthenticationProfileRecord, profile.id) is not None:
                raise DuplicateCredentialError(f"Credential profile already exists: {profile.id}")

            session.add(self._to_record(profile))
            try:
                session.commit()
            except IntegrityError as exc:
                raise DuplicateCredentialError(
                    f"Credential profile already exists: {profile.id}"
                ) from exc
        return profile

    def retrieve(self, profile_id: str) -> AuthenticationProfile:
        """Retrieve and decrypt a profile by identifier."""
        if not profile_id:
            raise CredentialValidationError("Profile id must not be empty")

        with self._session_factory() as session:
            record = session.get(AuthenticationProfileRecord, profile_id)
            if record is None:
                raise CredentialNotFoundError(f"Credential profile not found: {profile_id}")
            return self._to_profile(record)

    def update(self, profile: AuthenticationProfile) -> AuthenticationProfile:
        """Replace an existing profile or raise if it does not exist."""
        self._validate_profile(profile)
        with self._session_factory() as session:
            record = session.get(AuthenticationProfileRecord, profile.id)
            if record is None:
                raise CredentialNotFoundError(f"Credential profile not found: {profile.id}")

            self._apply_profile(record, profile)
            try:
                session.commit()
            except IntegrityError as exc:
                raise CredentialValidationError("Authentication profile could not be updated.") from exc
        return profile

    def delete(self, profile_id: str) -> None:
        """Delete a profile by identifier."""
        if not profile_id:
            raise CredentialValidationError("Profile id must not be empty")

        with self._session_factory() as session:
            record = session.get(AuthenticationProfileRecord, profile_id)
            if record is None:
                raise CredentialNotFoundError(f"Credential profile not found: {profile_id}")
            session.delete(record)
            session.commit()

    def list_profiles(self) -> list[AuthenticationProfile]:
        """Return all stored profiles with decrypted credential metadata."""
        with self._session_factory() as session:
            records = session.scalars(
                select(AuthenticationProfileRecord).order_by(AuthenticationProfileRecord.id)
            ).all()
            return [self._to_profile(record) for record in records]

    def exists(self, profile_id: str) -> bool:
        """Return whether a profile with the given identifier exists."""
        if not profile_id:
            return False
        with self._session_factory() as session:
            return session.get(AuthenticationProfileRecord, profile_id) is not None

    def _validate_profile(self, profile: AuthenticationProfile) -> None:
        """Validate profile values using the in-memory store's constraints."""
        if not isinstance(profile, AuthenticationProfile):
            raise CredentialValidationError("Profile must be an AuthenticationProfile")
        if not profile.id:
            raise CredentialValidationError("Profile id must not be empty")
        if profile.expires_at is not None and profile.last_validated_at is not None:
            expires_at = self._normalize_datetime(profile.expires_at)
            validated_at = self._normalize_datetime(profile.last_validated_at)
            if expires_at < validated_at:
                raise CredentialValidationError(
                    "Profile expiration is earlier than last validation time"
                )

    def _to_record(self, profile: AuthenticationProfile) -> AuthenticationProfileRecord:
        """Convert a schema profile into its persistence representation."""
        record = AuthenticationProfileRecord(
            id=profile.id,
            name=profile.name,
            auth_type=profile.auth_type.value,
            credential_reference=profile.credential_reference,
            encrypted_credential_metadata=self._vault.encrypt_metadata(profile.credential_metadata),
            validation_status=profile.validation_status.value,
            expires_at=profile.expires_at,
            last_validated_at=profile.last_validated_at,
            is_required=profile.is_required,
            scopes=list(profile.scopes),
            description=profile.description,
        )
        return record

    def _apply_profile(
        self,
        record: AuthenticationProfileRecord,
        profile: AuthenticationProfile,
    ) -> None:
        """Replace record fields while encrypting metadata before persistence."""
        record.name = profile.name
        record.auth_type = profile.auth_type.value
        record.credential_reference = profile.credential_reference
        record.encrypted_credential_metadata = self._vault.encrypt_metadata(
            profile.credential_metadata
        )
        record.validation_status = profile.validation_status.value
        record.expires_at = profile.expires_at
        record.last_validated_at = profile.last_validated_at
        record.is_required = profile.is_required
        record.scopes = list(profile.scopes)
        record.description = profile.description

    def _to_profile(self, record: AuthenticationProfileRecord) -> AuthenticationProfile:
        """Convert a persistence record to a schema, normalizing SQLite datetimes."""
        try:
            auth_type = AuthenticationType(record.auth_type)
            validation_status = AuthenticationValidationStatus(record.validation_status)
        except ValueError as exc:
            raise CredentialValidationError("Stored authentication profile has invalid enum values.") from exc

        return AuthenticationProfile(
            id=record.id,
            name=record.name,
            auth_type=auth_type,
            credential_reference=record.credential_reference,
            credential_metadata=self._vault.decrypt_metadata(
                record.encrypted_credential_metadata,
                auth_type,
            ),
            validation_status=validation_status,
            expires_at=self._normalize_optional_datetime(record.expires_at),
            last_validated_at=self._normalize_optional_datetime(record.last_validated_at),
            is_required=record.is_required,
            scopes=list(record.scopes),
            description=record.description,
        )

    def _normalize_optional_datetime(self, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return self._normalize_datetime(value)

    def _normalize_datetime(self, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value
