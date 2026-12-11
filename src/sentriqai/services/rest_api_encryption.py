import base64
import json
import os
from typing import Any
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sentriqai.core.config import settings

NONCE_SIZE = 12
KEY_SIZE = 32
FORMAT_VERSION = "v2"


class EncryptionConfigurationError(Exception):
    """Raised when the REST API encryption key is missing or invalid."""


class CredentialDecryptionError(Exception):
    """Raised when encrypted credentials cannot be authenticated or decoded."""


def _build_aad(tenant_id: UUID, connection_id: UUID) -> bytes:
    return (f"sentriqai:rest-api-credentials:v2:{tenant_id}:{connection_id}").encode()


def load_encryption_key(encoded_key: str | None = None) -> bytes:
    """Load and validate a URL-safe Base64-encoded AES-256 key."""

    if encoded_key is None:
        encoded_key = settings.rest_api_encryption_key

    if not encoded_key:
        raise EncryptionConfigurationError("REST_API_ENCRYPTION_KEY is not configured.")

    try:
        key = base64.b64decode(
            encoded_key,
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, base64.binascii.Error) as exc:
        raise EncryptionConfigurationError(
            "REST_API_ENCRYPTION_KEY must be valid URL-safe Base64."
        ) from exc

    if len(key) != KEY_SIZE:
        raise EncryptionConfigurationError(
            "REST_API_ENCRYPTION_KEY must decode to exactly 32 bytes."
        )

    return key


def encrypt_credentials(
    credentials: dict[str, Any],
    *,
    tenant_id: UUID,
    connection_id: UUID,
    key: bytes | None = None,
) -> str:
    """Encrypt credentials using connection-bound AES-256-GCM."""

    encryption_key = key if key is not None else load_encryption_key()

    if len(encryption_key) != KEY_SIZE:
        raise EncryptionConfigurationError(
            "AES-256-GCM requires a 32-byte encryption key."
        )

    plaintext = json.dumps(
        credentials,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    nonce = os.urandom(NONCE_SIZE)

    ciphertext = AESGCM(encryption_key).encrypt(
        nonce,
        plaintext,
        _build_aad(tenant_id, connection_id),
    )

    encoded_nonce = base64.urlsafe_b64encode(nonce).decode("ascii")
    encoded_ciphertext = base64.urlsafe_b64encode(ciphertext).decode("ascii")

    return f"{FORMAT_VERSION}:{encoded_nonce}:{encoded_ciphertext}"


def decrypt_credentials(
    encrypted_value: str,
    *,
    tenant_id: UUID,
    connection_id: UUID,
    key: bytes | None = None,
) -> dict[str, Any]:
    """Authenticate and decrypt connection-bound credentials."""

    encryption_key = key if key is not None else load_encryption_key()

    if len(encryption_key) != KEY_SIZE:
        raise EncryptionConfigurationError(
            "AES-256-GCM requires a 32-byte encryption key."
        )

    try:
        version, encoded_nonce, encoded_ciphertext = encrypted_value.split(":", 2)

        if version != FORMAT_VERSION:
            raise CredentialDecryptionError("Unsupported encrypted credential format.")

        nonce = base64.b64decode(
            encoded_nonce,
            altchars=b"-_",
            validate=True,
        )
        ciphertext = base64.b64decode(
            encoded_ciphertext,
            altchars=b"-_",
            validate=True,
        )

        if len(nonce) != NONCE_SIZE:
            raise CredentialDecryptionError("Invalid encryption nonce.")

        plaintext = AESGCM(encryption_key).decrypt(
            nonce,
            ciphertext,
            _build_aad(tenant_id, connection_id),
        )

        credentials = json.loads(plaintext)

        if not isinstance(credentials, dict):
            raise CredentialDecryptionError(
                "Decrypted credentials must be a JSON object."
            )

        return credentials

    except CredentialDecryptionError:
        raise
    except (ValueError, TypeError, InvalidTag, json.JSONDecodeError) as exc:
        raise CredentialDecryptionError(
            "Credentials could not be authenticated or decrypted."
        ) from exc
