"""OIDC Single Sign-On provider configuration scoped per organisation."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, Enum, ForeignKey, String, Text, UniqueConstraint, true
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db.database import Base
from models.base import TimestampMixin, UserRole, UUIDPk

if TYPE_CHECKING:
    from models.organisation import Organisation


class SsoProvider(Base, TimestampMixin):
    __tablename__ = "sso_providers"
    __table_args__ = (UniqueConstraint("org_id", name="uq_sso_providers_org_id"),)

    id: Mapped[uuid.UUID] = mapped_column(UUIDPk, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPk,
        ForeignKey("organisations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    provider_name: Mapped[str] = mapped_column(String(120), nullable=False)
    issuer_url: Mapped[str] = mapped_column(String(512), nullable=False)
    client_id: Mapped[str] = mapped_column(String(255), nullable=False)
    client_secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    scopes: Mapped[str] = mapped_column(
        String(255), nullable=False, default="openid email profile", server_default="openid email profile"
    )
    allowed_domains: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    auto_provision: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    default_role: Mapped[UserRole] = mapped_column(
        Enum(UserRole, name="user_role", values_callable=lambda e: [m.value for m in e]),
        nullable=False,
        default=UserRole.ANALYST,
        server_default="analyst",
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )

    organisation: Mapped["Organisation"] = relationship(back_populates="sso_provider")
