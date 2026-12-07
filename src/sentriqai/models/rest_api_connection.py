import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    Text,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sentriqai.core.database import Base

if TYPE_CHECKING:
    from sentriqai.models.log_source import LogSource


class RestApiConnection(Base):
    __tablename__ = "rest_api_connections"

    __table_args__ = (
        CheckConstraint(
            "auth_type IN ('none', 'api_key', 'basic', 'bearer', 'oauth2')",
            name="valid_auth_type",
        ),
        CheckConstraint(
            "status IN ('pending', 'connected', 'disconnected', 'error')",
            name="valid_status",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "log_source_id"],
            ["log_sources.tenant_id", "log_sources.id"],
            ondelete="RESTRICT",
            name="fk_rest_api_connections_log_source_tenant",
        ),
        Index("ix_rest_api_connections_log_source_id", "log_source_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, nullable=False, default=uuid.uuid4
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)

    log_source_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)

    name: Mapped[str] = mapped_column(String(100), nullable=False)

    base_url: Mapped[str] = mapped_column(String(2048), nullable=False)

    auth_type: Mapped[str] = mapped_column(String(30), nullable=False)

    encrypted_credentials: Mapped[str] = mapped_column(Text, nullable=False)

    status: Mapped[str] = mapped_column(String(30), default="pending", nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    log_source: Mapped["LogSource"] = relationship(
        back_populates="rest_api_connections"
    )


Index(
    "uq_rest_api_connections_tenant_source_name_lower",
    RestApiConnection.tenant_id,
    RestApiConnection.log_source_id,
    func.lower(RestApiConnection.name),
    unique=True,
)
