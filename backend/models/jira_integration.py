"""Per-organisation Jira Cloud integration credentials (encrypted at rest)."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, ForeignKey, String, Text, UniqueConstraint, true
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db.database import Base
from models.base import TimestampMixin, UUIDPk

if TYPE_CHECKING:
    from models.organisation import Organisation


class JiraIntegration(Base, TimestampMixin):
    __tablename__ = "jira_integrations"
    __table_args__ = (UniqueConstraint("org_id", name="uq_jira_integrations_org_id"),)

    id: Mapped[uuid.UUID] = mapped_column(UUIDPk, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPk,
        ForeignKey("organisations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    user_email: Mapped[str] = mapped_column(String(320), nullable=False)
    api_token_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    project_key: Mapped[str] = mapped_column(String(32), nullable=False)
    issue_type: Mapped[str] = mapped_column(
        String(64), nullable=False, default="Bug", server_default="Bug"
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )

    organisation: Mapped["Organisation"] = relationship(back_populates="jira_integration")
