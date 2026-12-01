"""Encrypted credential storage and retrieval (Credential Vault)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import os
from typing import cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import ValidationError

from app.schemas.auth import (
    ApiKeyCredentialMetadata,
    AuthenticationType,
    BasicAuthCredentialMetadata,
    BearerTokenCredentialMetadata,
    CredentialMetadata,
    CredentialMetadataBase,
    JwtCredentialMetadata,
    OAuth2CredentialMetadata,
)
from app.services.auth.exceptions import CredentialValidationError


_LOGGER = logging.getLogger(__name__)
_FALLBACK_KEY_SEED = b"AegisAPI local development credential encryption key"
_METADATA_MODELS: dict[AuthenticationType, type[CredentialMetadataBase]] = {
    AuthenticationType.API_KEY: ApiKeyCredentialMetadata,
    AuthenticationType.BEARER_TOKEN: BearerTokenCredentialMetadata,
    AuthenticationType.JWT: JwtCredentialMetadata,
    AuthenticationType.BASIC_AUTH: BasicAuthCredentialMetadata,
    AuthenticationType.OAUTH2: OAuth2CredentialMetadata,
}


class CredentialVault:
    """Encrypt and decrypt authentication credential metadata with AES-256-GCM."""

    def __init__(self, encryption_key: str | None = None) -> None:
        if encryption_key is None:
            _LOGGER.warning(
                "CREDENTIAL_ENCRYPTION_KEY is not configured; using a deterministic "
                "development-only credential encryption key."
            )
            self._key = hashlib.sha256(_FALLBACK_KEY_SEED).digest()
            return

        try:
            key = base64.b64decode(encryption_key, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise CredentialValidationError(
                "Credential encryption key must be valid base64 encoding of 32 bytes."
            ) from exc
        if len(key) != 32:
            raise CredentialValidationError(
                "Credential encryption key must be valid base64 encoding of 32 bytes."
            )
        self._key = key

    def encrypt_metadata(self, metadata: CredentialMetadata | None) -> str | None:
        """Encrypt credential metadata and return a versioned base64 payload."""
        if metadata is None:
            return None

        payload = json.dumps(metadata.model_dump(mode="json"), separators=(",", ":")).encode("utf-8")
        nonce = os.urandom(12)
        ciphertext = AESGCM(self._key).encrypt(nonce, payload, None)
        return "v1:" + base64.b64encode(nonce + ciphertext).decode("ascii")

    def decrypt_metadata(
        self,
        ciphertext: str | None,
        auth_type: AuthenticationType,
    ) -> CredentialMetadata | None:
        """Decrypt and validate metadata for the supplied authentication scheme."""
        if ciphertext is None:
            return None
        if not ciphertext.startswith("v1:"):
            raise CredentialValidationError("Credential metadata has an unsupported encryption format.")

        try:
            encrypted = base64.b64decode(ciphertext[3:], validate=True)
            if len(encrypted) <= 12 + 16:
                raise ValueError("Encrypted credential metadata is too short.")
            nonce, encrypted_payload = encrypted[:12], encrypted[12:]
            payload = AESGCM(self._key).decrypt(nonce, encrypted_payload, None)
            metadata_model = _METADATA_MODELS[auth_type]
            metadata = metadata_model.model_validate(json.loads(payload.decode("utf-8")))
        except (InvalidTag, ValueError, KeyError, TypeError, UnicodeDecodeError, binascii.Error, ValidationError) as exc:
            raise CredentialValidationError(
                "Credential metadata could not be decrypted or validated."
            ) from exc

        return cast(CredentialMetadata, metadata)
