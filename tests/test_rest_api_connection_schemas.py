import pytest
from pydantic import ValidationError

from sentriqai.schemas.rest_api_connection import (
    RestApiConnectionCreateRequest,
    RestApiConnectionUpdateRequest,
)


@pytest.mark.parametrize(
    ("auth_type", "credentials"),
    [
        ("none", {}),
        ("api_key", {"api_key": "secret", "header_name": "X-API-Key"}),
        ("basic", {"username": "admin", "password": "secret"}),
        ("bearer", {"token": "secret-token"}),
        (
            "oauth2",
            {
                "client_id": "client",
                "client_secret": "secret",
                "token_url": "https://auth.example.com/token",
            },
        ),
    ],
)
def test_create_connection_valid_authentication(auth_type, credentials):
    connection = RestApiConnectionCreateRequest(
        name="Production SIEM",
        base_url="https://siem.example.com/api/events",
        auth_type=auth_type,
        credentials=credentials,
    )

    assert connection.auth_type == auth_type
    assert connection.credentials == credentials


def test_create_connection_rejects_missing_credentials():
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="Production SIEM",
            base_url="https://siem.example.com",
            auth_type="bearer",
            credentials={},
        )


def test_create_connection_rejects_unexpected_credentials():
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="Production SIEM",
            base_url="https://siem.example.com",
            auth_type="bearer",
            credentials={
                "token": "secret",
                "password": "unexpected",
            },
        )


def test_create_connection_rejects_empty_credentials():
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="Production SIEM",
            base_url="https://siem.example.com",
            auth_type="bearer",
            credentials={"token": "   "},
        )


def test_create_connection_rejects_invalid_auth_type():
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="Production SIEM",
            base_url="https://siem.example.com",
            auth_type="custom",
            credentials={},
        )


@pytest.mark.parametrize(
    "base_url",
    [
        "not-a-url",
        "ftp://siem.example.com",
        "https://",
    ],
)
def test_create_connection_rejects_invalid_base_url(base_url):
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="Production SIEM",
            base_url=base_url,
            auth_type="none",
        )


@pytest.mark.parametrize(
    "header_name",
    [
        "X API Key",
        "X:API-Key",
        "X-API-Key\r\nInjected: true",
    ],
)
def test_api_key_rejects_invalid_header_name(header_name):
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="Production SIEM",
            base_url="https://siem.example.com",
            auth_type="api_key",
            credentials={
                "api_key": "secret",
                "header_name": header_name,
            },
        )


def test_create_connection_rejects_unknown_top_level_fields():
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="Production SIEM",
            base_url="https://siem.example.com",
            auth_type="none",
            tenant_id="some-tenant",
        )


def test_update_connection_accepts_metadata_only():
    update = RestApiConnectionUpdateRequest(name="Updated SIEM")

    assert update.name == "Updated SIEM"
    assert update.base_url is None


def test_update_connection_rejects_credentials():
    with pytest.raises(ValidationError):
        RestApiConnectionUpdateRequest(
            name="Updated SIEM",
            credentials={"token": "secret"},
        )


def test_create_connection_rejects_blank_name():
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="   ",
            base_url="https://siem.example.com",
            auth_type="none",
        )
