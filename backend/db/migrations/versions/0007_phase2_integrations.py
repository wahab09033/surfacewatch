"""Phase 2 OIDC SSO and Jira integration tables + finding ticket links.

Adds:
- ``oidc_subject`` on ``users`` (indexed by org)
- ``sso_providers`` for per-organisation OIDC Authorization Code + PKCE config
- ``jira_integrations`` for per-organisation Jira Cloud credentials (encrypted)
- ``external_ticket_key`` and ``external_ticket_url`` on ``findings``

Revision ID: 0007_phase2_integrations
Revises: 0006_security_workflow
Create Date: 2026-12-18

"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007_phase2_integrations"
down_revision: Union[str, None] = "0006_security_workflow"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

user_role = postgresql.ENUM(
    "owner", "admin", "analyst", "viewer", name="user_role", create_type=False
)


def upgrade() -> None:
    # --- users: oidc_subject ------------------------------------------------
    op.add_column("users", sa.Column("oidc_subject", sa.String(255), nullable=True))
    op.create_index("ix_users_org_oidc_subject", "users", ["org_id", "oidc_subject"])

    # --- findings: external Jira ticket link --------------------------------
    op.add_column("findings", sa.Column("external_ticket_key", sa.String(64), nullable=True))
    op.add_column("findings", sa.Column("external_ticket_url", sa.String(1024), nullable=True))

    # --- sso_providers ------------------------------------------------------
    op.create_table(
        "sso_providers",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organisations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("provider_name", sa.String(120), nullable=False),
        sa.Column("issuer_url", sa.String(512), nullable=False),
        sa.Column("client_id", sa.String(255), nullable=False),
        sa.Column("client_secret_encrypted", sa.Text(), nullable=True),
        sa.Column("scopes", sa.String(255), nullable=False, server_default="openid email profile"),
        sa.Column(
            "allowed_domains",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("auto_provision", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("default_role", user_role, nullable=False, server_default="analyst"),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("org_id", name="uq_sso_providers_org_id"),
    )
    op.create_index("ix_sso_providers_org_id", "sso_providers", ["org_id"])

    # --- jira_integrations --------------------------------------------------
    op.create_table(
        "jira_integrations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "org_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organisations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("base_url", sa.String(512), nullable=False),
        sa.Column("user_email", sa.String(320), nullable=False),
        sa.Column("api_token_encrypted", sa.Text(), nullable=False),
        sa.Column("project_key", sa.String(32), nullable=False),
        sa.Column("issue_type", sa.String(64), nullable=False, server_default="Bug"),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("org_id", name="uq_jira_integrations_org_id"),
    )
    op.create_index("ix_jira_integrations_org_id", "jira_integrations", ["org_id"])


def downgrade() -> None:
    op.drop_index("ix_jira_integrations_org_id", table_name="jira_integrations")
    op.drop_table("jira_integrations")

    op.drop_index("ix_sso_providers_org_id", table_name="sso_providers")
    op.drop_table("sso_providers")

    op.drop_column("findings", "external_ticket_url")
    op.drop_column("findings", "external_ticket_key")

    op.drop_index("ix_users_org_oidc_subject", table_name="users")
    op.drop_column("users", "oidc_subject")
