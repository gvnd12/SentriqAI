import re
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from sentriqai.services.outbound_http import validate_outbound_url

AuthType = Literal["none", "api_key", "basic", "bearer", "oauth2"]


def validate_credentials(
    auth_type: AuthType, credentials: dict[str, Any]
) -> dict[str, Any]:

    required_fields = {
        "none": set(),
        "api_key": {"api_key", "header_name"},
        "basic": {"username", "password"},
        "bearer": {"token"},
        "oauth2": {"client_id", "client_secret", "token_url"},
    }

    expected = required_fields[auth_type]
    if set(credentials) != expected:
        raise ValueError(
            f"Credentials for {auth_type} must contain exactly: "
            f"{', '.join(sorted(expected)) or 'no fields'}."
        )

    for key, value in credentials.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Credential field '{key}' must not be empty.")

    if auth_type == "api_key":
        header_name = credentials["header_name"].strip()

        if not re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", header_name):
            raise ValueError("Invalid API key header name.")

        credentials["header_name"] = header_name

    if auth_type == "oauth2":
        token_url = validate_outbound_url(credentials["token_url"])
        credentials["token_url"] = str(token_url)

    return credentials


class RestApiConnectionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    base_url: str = Field(min_length=1, max_length=2048)
    auth_type: AuthType
    credentials: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Name must not be empty.")
        return value

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value: str) -> str:
        value = value.strip()
        return str(validate_outbound_url(value))

    @model_validator(mode="after")
    def validate_auth_credentials(self):
        self.credentials = validate_credentials(self.auth_type, self.credentials)
        return self


class RestApiConnectionUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=100)
    base_url: str | None = Field(default=None, min_length=1, max_length=2048)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return value
        value = value.strip()
        if not value:
            raise ValueError("Name must not be empty.")
        return value

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return value
        value = value.strip()
        return str(validate_outbound_url(value))


class RestApiConnectionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    log_source_id: UUID
    name: str
    base_url: str
    auth_type: str
    status: str
    created_at: datetime
    updated_at: datetime
