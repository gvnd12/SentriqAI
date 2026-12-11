import pytest
from pydantic import ValidationError

from sentriqai.schemas.rest_api_connection import (
    RestApiConnectionCreateRequest,
    RestApiConnectionUpdateRequest,
)

# ---------------------------------------------------------------------------
# Create request: authentication validation
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# Create request: general validation
# ---------------------------------------------------------------------------


def test_create_connection_rejects_unknown_top_level_fields():
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="Production SIEM",
            base_url="https://siem.example.com",
            auth_type="none",
            tenant_id="some-tenant",
        )


def test_create_connection_rejects_blank_name():
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="   ",
            base_url="https://siem.example.com",
            auth_type="none",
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


# ---------------------------------------------------------------------------
# Create request: SSRF-safe URL validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example.com",
        "https://localhost",
        "https://internal.local",
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://169.254.169.254",
        "https://api.example.com:8443",
        "https://user:password@api.example.com",
    ],
)
def test_create_request_rejects_unsafe_base_url(url):
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="Test API",
            base_url=url,
            auth_type="none",
            credentials={},
        )


def test_create_request_accepts_valid_base_url():
    request = RestApiConnectionCreateRequest(
        name="Test API",
        base_url="https://api.example.com/",
        auth_type="none",
        credentials={},
    )

    assert request.base_url == "https://api.example.com/"


# ---------------------------------------------------------------------------
# OAuth2: token URL validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "token_url",
    [
        "http://auth.example.com/token",
        "https://localhost/token",
        "https://127.0.0.1/token",
        "https://169.254.169.254/latest",
        "https://auth.example.com:8443/token",
    ],
)
def test_oauth2_rejects_unsafe_token_url(token_url):
    with pytest.raises(ValidationError):
        RestApiConnectionCreateRequest(
            name="OAuth API",
            base_url="https://api.example.com",
            auth_type="oauth2",
            credentials={
                "client_id": "test-client",
                "client_secret": "test-secret",
                "token_url": token_url,
            },
        )


def test_oauth2_accepts_valid_token_url():
    request = RestApiConnectionCreateRequest(
        name="OAuth API",
        base_url="https://api.example.com",
        auth_type="oauth2",
        credentials={
            "client_id": "test-client",
            "client_secret": "test-secret",
            "token_url": "https://auth.example.com/token",
        },
    )

    assert request.credentials["token_url"] == "https://auth.example.com/token"


# ---------------------------------------------------------------------------
# Update request validation
# ---------------------------------------------------------------------------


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


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example.com",
        "https://localhost",
        "https://127.0.0.1",
        "https://api.example.com:8443",
    ],
)
def test_update_request_rejects_unsafe_base_url(url):
    with pytest.raises(ValidationError):
        RestApiConnectionUpdateRequest(base_url=url)


def test_update_request_accepts_valid_base_url():
    request = RestApiConnectionUpdateRequest(
        base_url="https://updated.example.com",
    )

    assert request.base_url == "https://updated.example.com"
