"""Authentication profile configuration endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import get_authentication_manager, get_credential_store
from app.schemas.auth import (
    AuthenticationProfile,
    AuthenticationType,
    AuthenticationValidationStatus,
    CredentialMetadata,
)
from app.services.auth.credential_store import CredentialStore
from app.services.auth.exceptions import (
    CredentialNotFoundError,
    CredentialValidationError,
    DuplicateCredentialError,
)
from app.services.auth.manager import AuthenticationManager


router = APIRouter(prefix="/auth", tags=["auth"])


class AuthenticationProfileCreate(BaseModel):
    """Request payload for creating one authentication profile."""

    model_config = ConfigDict(extra="forbid")

    id: str | None = None
    name: str = Field(..., min_length=1)
    auth_type: AuthenticationType
    credential_reference: str | None = None
    credential_metadata: CredentialMetadata | None = None
    expires_at: datetime | None = None
    is_required: bool = True
    scopes: list[str] = Field(default_factory=list)
    description: str | None = None


class AuthenticationProfileUpdate(BaseModel):
    """Request payload for updating mutable authentication profile fields."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    auth_type: AuthenticationType | None = None
    credential_reference: str | None = None
    credential_metadata: CredentialMetadata | None = None
    expires_at: datetime | None = None
    is_required: bool | None = None
    scopes: list[str] | None = None
    description: str | None = None


class AuthenticationProfileResponse(BaseModel):
    """Safe authentication profile representation for HTTP responses."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    auth_type: AuthenticationType
    credential_reference: str | None = None
    credential_metadata: CredentialMetadata | None = None
    validation_status: AuthenticationValidationStatus = AuthenticationValidationStatus.PENDING
    expires_at: datetime | None = None
    last_validated_at: datetime | None = None
    is_required: bool = True
    scopes: list[str] = Field(default_factory=list)
    description: str | None = None


def _mask_profile(profile: AuthenticationProfile) -> AuthenticationProfileResponse:
    """Return a response copy with sensitive credential fields masked."""
    if profile.credential_metadata is None:
        masked_metadata = None
    else:
        masked_metadata = profile.credential_metadata.model_copy(deep=True)
        for field_name in ("value", "token", "password", "access_token", "refresh_token"):
            secret = getattr(masked_metadata, field_name, None)
            if secret:
                setattr(masked_metadata, field_name, "***")

    return AuthenticationProfileResponse(
        id=profile.id,
        name=profile.name,
        auth_type=profile.auth_type,
        credential_reference=profile.credential_reference,
        credential_metadata=masked_metadata,
        validation_status=profile.validation_status,
        expires_at=profile.expires_at,
        last_validated_at=profile.last_validated_at,
        is_required=profile.is_required,
        scopes=list(profile.scopes),
        description=profile.description,
    )


def _apply_validation(
    profile: AuthenticationProfile,
    manager: AuthenticationManager,
) -> AuthenticationProfile:
    """Apply local validation status and timestamps, or raise an API error."""
    result = manager.validate_profile(profile)
    profile.validation_status = result.status
    profile.last_validated_at = datetime.now(UTC)
    if not result.success:
        raise CredentialValidationError(result.message)
    return profile


@router.post("/profiles", status_code=status.HTTP_201_CREATED, response_model=AuthenticationProfileResponse)
def create_profile(
    request: AuthenticationProfileCreate,
    store: Annotated[CredentialStore, Depends(get_credential_store)],
    manager: Annotated[AuthenticationManager, Depends(get_authentication_manager)],
) -> AuthenticationProfileResponse:
    """Create and store one authentication profile."""
    profile = AuthenticationProfile(
        id=request.id or str(uuid4()),
        name=request.name,
        auth_type=request.auth_type,
        credential_reference=request.credential_reference,
        credential_metadata=request.credential_metadata,
        expires_at=request.expires_at,
        is_required=request.is_required,
        scopes=request.scopes,
        description=request.description,
    )

    try:
        profile = _apply_validation(profile, manager)
        stored = store.store(profile)
    except DuplicateCredentialError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except CredentialValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    return _mask_profile(stored)


@router.get("/profiles", response_model=list[AuthenticationProfileResponse])
def list_profiles(
    store: Annotated[CredentialStore, Depends(get_credential_store)],
) -> list[AuthenticationProfileResponse]:
    """List all authentication profiles with sensitive fields masked."""
    return [_mask_profile(profile) for profile in store.list_profiles()]


@router.get("/profiles/{profile_id}", response_model=AuthenticationProfileResponse)
def get_profile(
    profile_id: str,
    store: Annotated[CredentialStore, Depends(get_credential_store)],
) -> AuthenticationProfileResponse:
    """Retrieve one authentication profile."""
    try:
        profile = store.retrieve(profile_id)
    except CredentialNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return _mask_profile(profile)


@router.put("/profiles/{profile_id}", response_model=AuthenticationProfileResponse)
def update_profile(
    profile_id: str,
    request: AuthenticationProfileUpdate,
    store: Annotated[CredentialStore, Depends(get_credential_store)],
    manager: Annotated[AuthenticationManager, Depends(get_authentication_manager)],
) -> AuthenticationProfileResponse:
    """Update one authentication profile."""
    try:
        existing = store.retrieve(profile_id)
    except CredentialNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    update_values: dict[str, object] = existing.model_dump()
    for field_name in request.model_fields_set:
        value = getattr(request, field_name)
        if field_name in {"name", "auth_type", "is_required"} and value is None:
            continue
        if field_name == "scopes" and value is None:
            continue
        update_values[field_name] = value

    try:
        profile = AuthenticationProfile.model_validate(update_values)
        profile = _apply_validation(profile, manager)
        stored = store.update(profile)
    except CredentialNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except CredentialValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    return _mask_profile(stored)


@router.delete("/profiles/{profile_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_profile(
    profile_id: str,
    store: Annotated[CredentialStore, Depends(get_credential_store)],
) -> Response:
    """Delete one authentication profile."""
    try:
        store.delete(profile_id)
    except CredentialNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)
