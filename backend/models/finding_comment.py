"""Threaded analyst comments on a finding."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db.database import Base
from models.base import TimestampMixin, UUIDPk

if TYPE_CHECKING:
    from models.finding import Finding
    from models.organisation import Organisation
    from models.user import User


class FindingComment(Base, TimestampMixin):
    __tablename__ = "finding_comments"

    id: Mapped[uuid.UUID] = mapped_column(UUIDPk, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPk,
        ForeignKey("organisations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUIDPk,
        ForeignKey("findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    author_id: Mapped[uuid.UUID | None] = mapped_column(
        UUIDPk,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    author_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    author_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    body: Mapped[str] = mapped_column(Text, nullable=False)

    organisation: Mapped["Organisation"] = relationship(back_populates="finding_comments")
    finding: Mapped["Finding"] = relationship(back_populates="comments")
    author: Mapped["User | None"] = relationship(foreign_keys=[author_id])

    def __repr__(self) -> str:  # pragma: no cover
        return f"<FindingComment finding={self.finding_id}>"


__all__ = ["FindingComment"]
