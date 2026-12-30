"""Per-organisation alert channels (Slack, Teams, Discord, Email, PagerDuty, Webhook).

Credentials (webhook URLs, signing secrets, PagerDuty routing keys) are encrypted
at rest in ``config_encrypted`` and never returned by the API — only ``target_hint``
is safe to expose to the console.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, String, Text, true
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db.database import Base
from models.base import NotificationChannelType, Severity, TimestampMixin, UUIDPk

if TYPE_CHECKING:
    from models.organisation import Organisation
    from models.user import User


class NotificationChannel(Base, TimestampMixin):
    __tablename__ = "notification_channels"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPk, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPk,
        ForeignKey("organisations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPk,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    channel_type: Mapped[NotificationChannelType] = mapped_column(
        Enum(
            NotificationChannelType,
            name="notification_channel_type",
            values_callable=lambda e: [m.value for m in e],
        ),
        nullable=False,
    )
    config_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_hint: Mapped[str | None] = mapped_column(String(255), nullable=True)
    min_severity: Mapped[Severity] = mapped_column(
        Enum(
            Severity,
            name="severity",
            create_type=False,
            values_callable=lambda e: [m.value for m in e],
        ),
        nullable=False,
        default=Severity.CRITICAL,
        server_default=Severity.CRITICAL.value,
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    last_delivered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    organisation: Mapped["Organisation"] = relationship(back_populates="notification_channels")
    creator: Mapped["User | None"] = relationship(foreign_keys=[created_by])

    def __repr__(self) -> str:  # pragma: no cover
        return f"<NotificationChannel {self.channel_type.value}:{self.name}>"


__all__ = ["NotificationChannel"]
