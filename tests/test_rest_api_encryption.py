
import base64
import json

import pytest

from sentriqai.services.rest_api_encryption import (
    CredentialDecryptionError,
    EncryptionConfigurationError,
    decrypt_credentials,
    encrypt_credentials,
    load_encryption_key,
)

TEST_KEY = bytes(range(32))
TEST_ENCODED_KEY = base64.urlsafe_b64encode(TEST_KEY).decode("ascii")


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

    encrypted = encrypt_credentials(credentials, key=TEST_KEY)

    assert encrypted.startswith("v1:")
    assert "test-api-key" not in encrypted
    assert decrypt_credentials(encrypted, key=TEST_KEY) == credentials


def test_encryption_uses_unique_nonces():
    credentials = {"api_key": "same-value"}

    first = encrypt_credentials(credentials, key=TEST_KEY)
    second = encrypt_credentials(credentials, key=TEST_KEY)

    assert first != second
    assert decrypt_credentials(first, key=TEST_KEY) == credentials
    assert decrypt_credentials(second, key=TEST_KEY) == credentials


def test_decryption_rejects_wrong_key():
    encrypted = encrypt_credentials(
        {"api_key": "test-api-key"},
        key=TEST_KEY,
    )

    wrong_key = bytes(reversed(range(32)))

    with pytest.raises(CredentialDecryptionError):
        decrypt_credentials(encrypted, key=wrong_key)


def test_decryption_rejects_tampered_ciphertext():
    encrypted = encrypt_credentials(
        {"api_key": "test-api-key"},
        key=TEST_KEY,
    )

    version, nonce, ciphertext = encrypted.split(":")
    raw_ciphertext = bytearray(
        base64.urlsafe_b64decode(ciphertext)
    )
    raw_ciphertext[0] ^= 1

    tampered = (
        f"{version}:{nonce}:"
        f"{base64.urlsafe_b64encode(raw_ciphertext).decode('ascii')}"
    )

    with pytest.raises(CredentialDecryptionError):
        decrypt_credentials(tampered, key=TEST_KEY)


def test_decryption_rejects_unsupported_version():
    encrypted = encrypt_credentials(
        {"api_key": "test-api-key"},
        key=TEST_KEY,
    )

    _, nonce, ciphertext = encrypted.split(":")

    with pytest.raises(CredentialDecryptionError):
        decrypt_credentials(
            f"v2:{nonce}:{ciphertext}",
            key=TEST_KEY,
        )


def test_decrypted_value_must_be_json_object():
    import os

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    ciphertext = AESGCM(TEST_KEY).encrypt(
        nonce,
        json.dumps(["not", "an", "object"]).encode(),
        b"sentriqai:rest-api-credentials:v1",
    )

    encrypted = (
        "v1:"
        f"{base64.urlsafe_b64encode(nonce).decode()}:"
        f"{base64.urlsafe_b64encode(ciphertext).decode()}"
    )

    with pytest.raises(CredentialDecryptionError):
        decrypt_credentials(encrypted, key=TEST_KEY)
