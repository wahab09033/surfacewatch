"""Add verification_method to domain_verifications for HTTPS .well-known checks.

Revision ID: 0008_domain_http_verify
Revises: 0007_phase2_integrations
Create Date: 2026-12-18

"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0008_domain_http_verify"
down_revision: Union[str, None] = "0007_phase2_integrations"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "domain_verifications",
        sa.Column(
            "verification_method",
            sa.String(length=16),
            nullable=False,
            server_default="dns",
        ),
    )


def downgrade() -> None:
    op.drop_column("domain_verifications", "verification_method")
