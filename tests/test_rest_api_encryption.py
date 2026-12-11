import base64
import json
import os
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sentriqai.services.rest_api_encryption import (
    CredentialDecryptionError,
    EncryptionConfigurationError,
    decrypt_credentials,
    encrypt_credentials,
    load_encryption_key,
)

TEST_KEY = bytes(range(32))
TEST_ENCODED_KEY = base64.urlsafe_b64encode(TEST_KEY).decode("ascii")
TENANT_ID = uuid4()
CONNECTION_ID = uuid4()


def encrypt_test_credentials(credentials: dict) -> str:
    return encrypt_credentials(
        credentials,
        tenant_id=TENANT_ID,
        connection_id=CONNECTION_ID,
        key=TEST_KEY,
    )


def decrypt_test_credentials(encrypted: str) -> dict:
    return decrypt_credentials(
        encrypted,
        tenant_id=TENANT_ID,
        connection_id=CONNECTION_ID,
        key=TEST_KEY,
    )


def test_load_valid_encryption_key():
    assert load_encryption_key(TEST_ENCODED_KEY) == TEST_KEY


def test_load_missing_encryption_key():
    with pytest.raises(EncryptionConfigurationError):
        load_encryption_key("")


def test_load_invalid_encryption_key():
    with pytest.raises(EncryptionConfigurationError):
        load_encryption_key("invalid-key")


def test_load_wrong_length_encryption_key():
    short_key = base64.urlsafe_b64encode(b"short").decode("ascii")

    with pytest.raises(EncryptionConfigurationError):
        load_encryption_key(short_key)


def test_encrypt_and_decrypt_credentials():
    credentials = {
        "api_key": "test-api-key",
        "username": "test-user",
        "password": "test-password",
    }

    encrypted = encrypt_test_credentials(credentials)

    assert encrypted.startswith("v2:")
    assert "test-api-key" not in encrypted
    assert decrypt_test_credentials(encrypted) == credentials


def test_encryption_uses_unique_nonces():
    credentials = {"api_key": "same-value"}

    first = encrypt_test_credentials(credentials)
    second = encrypt_test_credentials(credentials)

    assert first != second
    assert decrypt_test_credentials(first) == credentials
    assert decrypt_test_credentials(second) == credentials


def test_decryption_rejects_wrong_key():
    encrypted = encrypt_test_credentials({"api_key": "test-api-key"})
    wrong_key = bytes(reversed(range(32)))

    with pytest.raises(CredentialDecryptionError):
        decrypt_credentials(
            encrypted,
            tenant_id=TENANT_ID,
            connection_id=CONNECTION_ID,
            key=wrong_key,
        )


def test_decryption_rejects_different_tenant():
    encrypted = encrypt_test_credentials({"api_key": "test-api-key"})

    with pytest.raises(CredentialDecryptionError):
        decrypt_credentials(
            encrypted,
            tenant_id=uuid4(),
            connection_id=CONNECTION_ID,
            key=TEST_KEY,
        )


def test_decryption_rejects_different_connection():
    encrypted = encrypt_test_credentials({"api_key": "test-api-key"})

    with pytest.raises(CredentialDecryptionError):
        decrypt_credentials(
            encrypted,
            tenant_id=TENANT_ID,
            connection_id=uuid4(),
            key=TEST_KEY,
        )


def test_decryption_rejects_tampered_ciphertext():
    encrypted = encrypt_test_credentials({"api_key": "test-api-key"})

    version, nonce, ciphertext = encrypted.split(":")
    raw_ciphertext = bytearray(base64.urlsafe_b64decode(ciphertext))
    raw_ciphertext[0] ^= 1

    tampered = (
        f"{version}:{nonce}:{base64.urlsafe_b64encode(raw_ciphertext).decode('ascii')}"
    )

    with pytest.raises(CredentialDecryptionError):
        decrypt_test_credentials(tampered)


def test_decryption_rejects_unsupported_version():
    encrypted = encrypt_test_credentials({"api_key": "test-api-key"})

    _, nonce, ciphertext = encrypted.split(":")

    with pytest.raises(CredentialDecryptionError):
        decrypt_test_credentials(f"v1:{nonce}:{ciphertext}")


def test_decrypted_value_must_be_json_object():
    nonce = os.urandom(12)

    aad = (f"sentriqai:rest-api-credentials:v2:{TENANT_ID}:{CONNECTION_ID}").encode()

    ciphertext = AESGCM(TEST_KEY).encrypt(
        nonce,
        json.dumps(["not", "an", "object"]).encode(),
        aad,
    )

    encrypted = (
        "v2:"
        f"{base64.urlsafe_b64encode(nonce).decode()}:"
        f"{base64.urlsafe_b64encode(ciphertext).decode()}"
    )

    with pytest.raises(CredentialDecryptionError):
        decrypt_test_credentials(encrypted)
