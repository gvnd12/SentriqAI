from uuid import UUID

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentriqai.models import RestApiConnection, TenantUser, User


async def get_auth_headers(
    client: AsyncClient,
    email: str = "rest-api-owner@example.com",
) -> dict[str, str]:
    register_response = await client.post(
        "/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": "REST API Test Owner",
        },
    )
    assert register_response.status_code == 201

    login_response = await client.post(
        "/auth/login",
        json={
            "email": email,
            "password": "StrongPassword123!",
        },
    )
    assert login_response.status_code == 200

    return {"Authorization": f"Bearer {login_response.json()['access_token']}"}


async def create_tenant(
    client: AsyncClient,
    headers: dict[str, str],
    name: str,
) -> str:
    response = await client.post(
        "/tenants",
        headers=headers,
        json={"name": name},
    )
    assert response.status_code == 201
    return response.json()["id"]


async def create_log_source(
    client: AsyncClient,
    headers: dict[str, str],
    tenant_id: str,
    name: str = "REST API Test Source",
) -> str:
    response = await client.post(
        "/log-sources",
        headers=headers | {"X-Tenant-ID": tenant_id},
        json={
            "name": name,
            "provider": "splunk",
        },
    )
    assert response.status_code == 201
    return response.json()["id"]


async def create_connection(
    client: AsyncClient,
    headers: dict[str, str],
    log_source_id: str,
    tenant_id: str,
    name: str = "Production API",
) -> dict:
    response = await client.post(
        f"/log-sources/{log_source_id}/rest-api-connections",
        headers=headers | {"X-Tenant-ID": tenant_id},
        json={
            "name": name,
            "base_url": "https://api.example.com",
            "auth_type": "api_key",
            "credentials": {
                "api_key": "test-secret-api-key",
                "header_name": "X-API-Key",
            },
        },
    )
    assert response.status_code == 201
    return response.json()


async def add_tenant_member(
    client: AsyncClient,
    test_engine,
    tenant_id: str,
    email: str,
    role: str,
) -> dict[str, str]:
    headers = await get_auth_headers(client, email=email)

    async with AsyncSession(test_engine) as session:
        user = await session.scalar(select(User).where(User.email == email))
        assert user is not None

        session.add(
            TenantUser(
                tenant_id=UUID(tenant_id),
                user_id=user.id,
                role=role,
            )
        )
        await session.commit()

    return headers | {"X-Tenant-ID": tenant_id}


@pytest.mark.asyncio
async def test_create_rest_api_connection(
    client: AsyncClient,
    test_engine,
) -> None:
    headers = await get_auth_headers(client)
    tenant_id = await create_tenant(client, headers, "REST API Create Tenant")
    log_source_id = await create_log_source(client, headers, tenant_id)

    data = await create_connection(client, headers, log_source_id, tenant_id)

    assert data["name"] == "Production API"
    assert data["tenant_id"] == tenant_id
    assert data["log_source_id"] == log_source_id
    assert data["base_url"] == "https://api.example.com"
    assert data["auth_type"] == "api_key"
    assert data["status"] == "pending"

    # Responses must never expose stored or plaintext credentials.
    assert "encrypted_credentials" not in data
    assert "credentials" not in data
    assert "test-secret-api-key" not in str(data)

    async with AsyncSession(test_engine) as session:
        connection = await session.get(RestApiConnection, UUID(data["id"]))

    assert connection is not None
    assert connection.encrypted_credentials
    assert "test-secret-api-key" not in connection.encrypted_credentials


@pytest.mark.asyncio
async def test_list_rest_api_connections(
    client: AsyncClient,
) -> None:
    headers = await get_auth_headers(client)
    tenant_id = await create_tenant(client, headers, "REST API List Tenant")
    log_source_id = await create_log_source(client, headers, tenant_id)

    await create_connection(client, headers, log_source_id, tenant_id, "First API")
    await create_connection(client, headers, log_source_id, tenant_id, "Second API")

    response = await client.get(
        f"/log-sources/{log_source_id}/rest-api-connections",
        headers=headers | {"X-Tenant-ID": tenant_id},
    )

    assert response.status_code == 200
    data = response.json()
    assert len(data) == 2
    assert {item["name"] for item in data} == {
        "First API",
        "Second API",
    }
    assert all("encrypted_credentials" not in item for item in data)


@pytest.mark.asyncio
async def test_get_rest_api_connection(
    client: AsyncClient,
) -> None:
    headers = await get_auth_headers(client)
    tenant_id = await create_tenant(client, headers, "REST API Get Tenant")
    log_source_id = await create_log_source(client, headers, tenant_id)

    created = await create_connection(client, headers, log_source_id, tenant_id)

    response = await client.get(
        f"/log-sources/{log_source_id}/rest-api-connections/{created['id']}",
        headers=headers | {"X-Tenant-ID": tenant_id},
    )

    assert response.status_code == 200
    assert response.json()["id"] == created["id"]
    assert "encrypted_credentials" not in response.json()


@pytest.mark.asyncio
async def test_update_rest_api_connection(
    client: AsyncClient,
) -> None:
    headers = await get_auth_headers(client)
    tenant_id = await create_tenant(client, headers, "REST API Update Tenant")
    log_source_id = await create_log_source(client, headers, tenant_id)

    created = await create_connection(client, headers, log_source_id, tenant_id)

    response = await client.patch(
        f"/log-sources/{log_source_id}/rest-api-connections/{created['id']}",
        headers=headers | {"X-Tenant-ID": tenant_id},
        json={
            "name": "Updated API",
            "base_url": "https://updated.example.com",
        },
    )

    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "Updated API"
    assert data["base_url"] == "https://updated.example.com"
    assert "encrypted_credentials" not in data


@pytest.mark.asyncio
async def test_delete_rest_api_connection(
    client: AsyncClient,
) -> None:
    headers = await get_auth_headers(client)
    tenant_id = await create_tenant(client, headers, "REST API Delete Tenant")
    log_source_id = await create_log_source(client, headers, tenant_id)

    created = await create_connection(client, headers, log_source_id, tenant_id)

    endpoint = f"/log-sources/{log_source_id}/rest-api-connections/{created['id']}"
    tenant_headers = headers | {"X-Tenant-ID": tenant_id}

    delete_response = await client.delete(endpoint, headers=tenant_headers)
    get_response = await client.get(endpoint, headers=tenant_headers)

    assert delete_response.status_code == 204
    assert get_response.status_code == 404


@pytest.mark.asyncio
async def test_rest_api_connection_name_is_case_insensitive(
    client: AsyncClient,
) -> None:
    headers = await get_auth_headers(client)
    tenant_id = await create_tenant(client, headers, "REST API Duplicate Tenant")
    log_source_id = await create_log_source(client, headers, tenant_id)

    await create_connection(client, headers, log_source_id, tenant_id, "Production API")

    response = await client.post(
        f"/log-sources/{log_source_id}/rest-api-connections",
        headers=headers | {"X-Tenant-ID": tenant_id},
        json={
            "name": "production api",
            "base_url": "https://another.example.com",
            "auth_type": "none",
            "credentials": {},
        },
    )

    assert response.status_code == 409


@pytest.mark.asyncio
async def test_rest_api_connections_are_isolated_between_tenants(
    client: AsyncClient,
) -> None:
    headers = await get_auth_headers(client)

    tenant_one = await create_tenant(client, headers, "REST API Tenant One")
    tenant_two = await create_tenant(client, headers, "REST API Tenant Two")

    log_source_one = await create_log_source(client, headers, tenant_one)
    created = await create_connection(client, headers, log_source_one, tenant_one)

    tenant_two_headers = headers | {"X-Tenant-ID": tenant_two}

    get_response = await client.get(
        f"/log-sources/{log_source_one}/rest-api-connections/{created['id']}",
        headers=tenant_two_headers,
    )
    list_response = await client.get(
        f"/log-sources/{log_source_one}/rest-api-connections",
        headers=tenant_two_headers,
    )

    assert get_response.status_code == 404
    assert list_response.status_code == 404


@pytest.mark.asyncio
async def test_rest_api_connection_rejects_wrong_log_source(
    client: AsyncClient,
) -> None:
    headers = await get_auth_headers(client)
    tenant_id = await create_tenant(client, headers, "REST API Wrong Source Tenant")

    source_one = await create_log_source(client, headers, tenant_id)
    source_two = await create_log_source(
        client,
        headers,
        tenant_id,
        name="Other REST API Source",
    )

    created = await create_connection(client, headers, source_one, tenant_id)

    response = await client.get(
        f"/log-sources/{source_two}/rest-api-connections/{created['id']}",
        headers=headers | {"X-Tenant-ID": tenant_id},
    )

    assert response.status_code == 404


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["analyst", "viewer"])
@pytest.mark.parametrize(
    "operation",
    ["create", "list", "get", "update", "delete"],
)
async def test_rest_api_connection_role_permissions(
    client: AsyncClient,
    test_engine,
    role: str,
    operation: str,
) -> None:
    owner_headers = await get_auth_headers(client)
    tenant_id = await create_tenant(
        client, owner_headers, f"REST API RBAC {role} {operation}"
    )
    log_source_id = await create_log_source(client, owner_headers, tenant_id)

    # Create an existing connection as the tenant owner.
    created = await create_connection(client, owner_headers, log_source_id, tenant_id)

    member_headers = await add_tenant_member(
        client,
        test_engine,
        tenant_id,
        f"rest-api-{role}-{operation}@example.com",
        role,
    )

    collection_endpoint = f"/log-sources/{log_source_id}/rest-api-connections"
    connection_endpoint = f"{collection_endpoint}/{created['id']}"

    if operation == "create":
        response = await client.post(
            collection_endpoint,
            headers=member_headers,
            json={
                "name": "Member API",
                "base_url": "https://api.example.com",
                "auth_type": "none",
                "credentials": {},
            },
        )
    elif operation == "list":
        response = await client.get(
            collection_endpoint,
            headers=member_headers,
        )
    elif operation == "get":
        response = await client.get(
            connection_endpoint,
            headers=member_headers,
        )
    elif operation == "update":
        response = await client.patch(
            connection_endpoint,
            headers=member_headers,
            json={"name": "Member Updated API"},
        )
    else:
        response = await client.delete(
            connection_endpoint,
            headers=member_headers,
        )

    assert response.status_code == 403


@pytest.mark.asyncio
async def test_rest_api_connection_requires_authentication(
    client: AsyncClient,
) -> None:
    response = await client.get(
        f"/log-sources/{UUID(int=1)}/rest-api-connections",
        headers={"X-Tenant-ID": str(UUID(int=2))},
    )

    assert response.status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["get", "update", "delete"])
async def test_nonexistent_rest_api_connection_returns_404(
    client: AsyncClient,
    operation: str,
) -> None:
    headers = await get_auth_headers(client)
    tenant_id = await create_tenant(
        client, headers, f"REST API Missing Connection {operation}"
    )
    log_source_id = await create_log_source(client, headers, tenant_id)

    endpoint = f"/log-sources/{log_source_id}/rest-api-connections/{UUID(int=999)}"
    tenant_headers = headers | {"X-Tenant-ID": tenant_id}

    if operation == "get":
        response = await client.get(endpoint, headers=tenant_headers)
    elif operation == "update":
        response = await client.patch(
            endpoint,
            headers=tenant_headers,
            json={"name": "Updated API"},
        )
    else:
        response = await client.delete(endpoint, headers=tenant_headers)

    assert response.status_code == 404


@pytest.mark.asyncio
async def test_nonexistent_log_source_returns_404(
    client: AsyncClient,
) -> None:
    headers = await get_auth_headers(client)
    tenant_id = await create_tenant(client, headers, "REST API Missing Log Source")

    response = await client.get(
        f"/log-sources/{UUID(int=999)}/rest-api-connections",
        headers=headers | {"X-Tenant-ID": tenant_id},
    )

    assert response.status_code == 404


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "operation",
    ["create", "list", "get", "update", "delete"],
)
async def test_rest_api_connection_admin_permissions(
    client: AsyncClient,
    test_engine,
    operation: str,
) -> None:
    owner_headers = await get_auth_headers(client)
    tenant_id = await create_tenant(
        client, owner_headers, f"REST API Admin RBAC {operation}"
    )
    log_source_id = await create_log_source(client, owner_headers, tenant_id)

    created = await create_connection(client, owner_headers, log_source_id, tenant_id)

    admin_headers = await add_tenant_member(
        client,
        test_engine,
        tenant_id,
        f"rest-api-admin-{operation}@example.com",
        "admin",
    )

    collection_endpoint = f"/log-sources/{log_source_id}/rest-api-connections"
    connection_endpoint = f"{collection_endpoint}/{created['id']}"

    if operation == "create":
        response = await client.post(
            collection_endpoint,
            headers=admin_headers,
            json={
                "name": "Admin Created API",
                "base_url": "https://api.example.com",
                "auth_type": "none",
                "credentials": {},
            },
        )
        expected_status = 201

    elif operation == "list":
        response = await client.get(
            collection_endpoint,
            headers=admin_headers,
        )
        expected_status = 200

    elif operation == "get":
        response = await client.get(
            connection_endpoint,
            headers=admin_headers,
        )
        expected_status = 200

    elif operation == "update":
        response = await client.patch(
            connection_endpoint,
            headers=admin_headers,
            json={"name": "Admin Updated API"},
        )
        expected_status = 200

    else:
        response = await client.delete(
            connection_endpoint,
            headers=admin_headers,
        )
        expected_status = 204

    assert response.status_code == expected_status


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "base_url",
    [
        "http://api.example.com",
        "https://localhost",
        "https://127.0.0.1",
        "https://api.example.com:8443",
    ],
)
async def test_create_rest_api_connection_rejects_unsafe_base_url(
    client: AsyncClient,
    base_url: str,
) -> None:
    headers = await get_auth_headers(client)
    tenant_id = await create_tenant(client, headers, "REST API Unsafe URL Tenant")
    log_source_id = await create_log_source(client, headers, tenant_id)

    response = await client.post(
        f"/log-sources/{log_source_id}/rest-api-connections",
        headers=headers | {"X-Tenant-ID": tenant_id},
        json={
            "name": "Unsafe API",
            "base_url": base_url,
            "auth_type": "none",
            "credentials": {},
        },
    )

    assert response.status_code == 422


@pytest.mark.asyncio
async def test_update_rest_api_connection_rejects_unsafe_base_url(
    client: AsyncClient,
) -> None:
    headers = await get_auth_headers(client)
    tenant_id = await create_tenant(client, headers, "REST API Unsafe Update Tenant")
    log_source_id = await create_log_source(client, headers, tenant_id)

    created = await create_connection(client, headers, log_source_id, tenant_id)

    response = await client.patch(
        f"/log-sources/{log_source_id}/rest-api-connections/{created['id']}",
        headers=headers | {"X-Tenant-ID": tenant_id},
        json={"base_url": "http://internal.example.com"},
    )

    assert response.status_code == 422
