from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sentriqai.core.dependencies import (
    CurrentTenant,
    get_db,
    require_tenant_role,
)
from sentriqai.models import LogSource, RestApiConnection
from sentriqai.schemas.rest_api_connection import (
    RestApiConnectionCreateRequest,
    RestApiConnectionResponse,
    RestApiConnectionUpdateRequest,
)
from sentriqai.services.rest_api_encryption import encrypt_credentials

rest_api_connection_router = APIRouter()

CONNECTION_NAME_CONSTRAINT = "uq_rest_api_connections_tenant_source_name_lower"


async def _get_log_source(
    session: AsyncSession,
    tenant_id: UUID,
    log_source_id: UUID,
) -> LogSource:
    log_source = await session.scalar(
        select(LogSource).where(
            LogSource.id == log_source_id,
            LogSource.tenant_id == tenant_id,
        )
    )

    if log_source is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Log source not found.",
        )

    return log_source


async def _get_connection(
    session: AsyncSession,
    tenant_id: UUID,
    log_source_id: UUID,
    connection_id: UUID,
) -> RestApiConnection:
    connection = await session.scalar(
        select(RestApiConnection).where(
            RestApiConnection.id == connection_id,
            RestApiConnection.tenant_id == tenant_id,
            RestApiConnection.log_source_id == log_source_id,
        )
    )

    if connection is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="REST API connection not found.",
        )

    return connection


def _raise_integrity_error(exc: IntegrityError) -> None:
    original_error = getattr(exc.orig, "diag", None)
    constraint_name = getattr(original_error, "constraint_name", None)

    if constraint_name == CONNECTION_NAME_CONSTRAINT:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A REST API connection with this name already exists.",
        ) from exc

    raise exc


@rest_api_connection_router.post(
    "/{log_source_id}/rest-api-connections",
    response_model=RestApiConnectionResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_rest_api_connection(
    log_source_id: UUID,
    payload: RestApiConnectionCreateRequest,
    current_tenant: Annotated[
        CurrentTenant,
        Depends(require_tenant_role("owner", "admin")),
    ],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> RestApiConnection:
    tenant_id = current_tenant.tenant.id

    log_source = await _get_log_source(session, tenant_id, log_source_id)

    existing_connection = await session.scalar(
        select(RestApiConnection).where(
            RestApiConnection.tenant_id == tenant_id,
            RestApiConnection.log_source_id == log_source.id,
            func.lower(RestApiConnection.name) == payload.name.lower(),
        )
    )

    if existing_connection:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A REST API connection with this name already exists.",
        )

    connection_id = uuid4()

    connection = RestApiConnection(
        id=connection_id,
        tenant_id=tenant_id,
        log_source_id=log_source.id,
        name=payload.name,
        base_url=str(payload.base_url),
        auth_type=payload.auth_type,
        encrypted_credentials=encrypt_credentials(
            payload.credentials,
            tenant_id=tenant_id,
            connection_id=connection_id,
        ),
        status="pending",
    )

    session.add(connection)

    try:
        await session.commit()
        await session.refresh(connection)
    except IntegrityError as exc:
        await session.rollback()
        _raise_integrity_error(exc)

    return connection


@rest_api_connection_router.get(
    "/{log_source_id}/rest-api-connections",
    response_model=list[RestApiConnectionResponse],
    status_code=status.HTTP_200_OK,
)
async def list_rest_api_connections(
    log_source_id: UUID,
    current_tenant: Annotated[
        CurrentTenant,
        Depends(require_tenant_role("owner", "admin")),
    ],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[RestApiConnection]:
    tenant_id = current_tenant.tenant.id

    await _get_log_source(session, tenant_id, log_source_id)

    result = await session.scalars(
        select(RestApiConnection)
        .where(
            RestApiConnection.tenant_id == tenant_id,
            RestApiConnection.log_source_id == log_source_id,
        )
        .order_by(RestApiConnection.created_at.desc())
    )

    return list(result.all())


@rest_api_connection_router.get(
    "/{log_source_id}/rest-api-connections/{connection_id}",
    response_model=RestApiConnectionResponse,
    status_code=status.HTTP_200_OK,
)
async def get_rest_api_connection(
    log_source_id: UUID,
    connection_id: UUID,
    current_tenant: Annotated[
        CurrentTenant,
        Depends(require_tenant_role("owner", "admin")),
    ],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> RestApiConnection:
    return await _get_connection(
        session,
        current_tenant.tenant.id,
        log_source_id,
        connection_id,
    )


@rest_api_connection_router.patch(
    "/{log_source_id}/rest-api-connections/{connection_id}",
    response_model=RestApiConnectionResponse,
    status_code=status.HTTP_200_OK,
)
async def update_rest_api_connection(
    log_source_id: UUID,
    connection_id: UUID,
    payload: RestApiConnectionUpdateRequest,
    current_tenant: Annotated[
        CurrentTenant,
        Depends(require_tenant_role("owner", "admin")),
    ],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> RestApiConnection:
    connection = await _get_connection(
        session,
        current_tenant.tenant.id,
        log_source_id,
        connection_id,
    )

    update_data = payload.model_dump(exclude_unset=True)

    if not update_data:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="At least one field must be provided.",
        )

    for field, value in update_data.items():
        if value is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"{field} cannot be null.",
            )

    if "name" in update_data:
        existing_connection = await session.scalar(
            select(RestApiConnection).where(
                RestApiConnection.tenant_id == current_tenant.tenant.id,
                RestApiConnection.log_source_id == log_source_id,
                func.lower(RestApiConnection.name) == update_data["name"].lower(),
                RestApiConnection.id != connection_id,
            )
        )

        if existing_connection:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A REST API connection with this name already exists.",
            )

    if "base_url" in update_data:
        update_data["base_url"] = str(update_data["base_url"])

    for field, value in update_data.items():
        setattr(connection, field, value)

    try:
        await session.commit()
        await session.refresh(connection)
    except IntegrityError as exc:
        await session.rollback()
        _raise_integrity_error(exc)

    return connection


@rest_api_connection_router.delete(
    "/{log_source_id}/rest-api-connections/{connection_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_rest_api_connection(
    log_source_id: UUID,
    connection_id: UUID,
    current_tenant: Annotated[
        CurrentTenant,
        Depends(require_tenant_role("owner", "admin")),
    ],
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    connection = await _get_connection(
        session,
        current_tenant.tenant.id,
        log_source_id,
        connection_id,
    )

    await session.delete(connection)
    await session.commit()

    return Response(status_code=status.HTTP_204_NO_CONTENT)
