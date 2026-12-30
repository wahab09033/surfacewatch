"""Append-only organisation audit trail for security-relevant actions."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import DateTime, ForeignKey, Index, String, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db.database import Base
from models.base import UUIDPk

if TYPE_CHECKING:
    from models.organisation import Organisation
    from models.user import User


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_org_created", "org_id", "created_at"),
        Index("ix_audit_logs_org_action", "org_id", "action"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUIDPk, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPk,
        ForeignKey("organisations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # SET NULL + snapshot email so deleting or deactivating a user never erases
    # who performed historical changes.
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPk,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    actor_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False, default="user")

    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )

    organisation: Mapped["Organisation"] = relationship(back_populates="audit_logs")
    actor: Mapped["User | None"] = relationship(foreign_keys=[actor_user_id])

    def __repr__(self) -> str:  # pragma: no cover
        return f"<AuditLog {self.action} org={self.org_id}>"


__all__ = ["AuditLog"]
