"""Audit logging helpers.

Security-sensitive mutations write an ``AuditLog`` row in the same database
session or commit safely without ever recording secrets (passwords, raw tokens,
API keys, webhook URLs).
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from core.ratelimit import client_ip
from models.audit_log import AuditLog

_SENSITIVE_KEYS = frozenset(
    {
        "password",
        "current_password",
        "new_password",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "api_key",
        "webhook_url",
        "routing_key",
        "signing_secret",
        "mfa_secret",
    }
)


def _sanitise_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for key, value in details.items():
        if str(key).lower() in _SENSITIVE_KEYS:
            clean[str(key)] = "[redacted]"
        elif isinstance(value, uuid.UUID):
            clean[str(key)] = str(value)
        else:
            clean[str(key)] = value
    return clean


def add_audit_log(
    db: AsyncSession,
    *,
    org_id: uuid.UUID,
    action: str,
    resource_type: str,
    resource_id: uuid.UUID | str | None = None,
    actor_user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    actor_type: str = "user",
    request: Request | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Attach an ``AuditLog`` row to ``db`` so it commits with the caller."""
    resolved_ip = ip_address or (client_ip(request) if request is not None else None)
    entry = AuditLog(
        org_id=org_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        actor_type=actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        ip_address=resolved_ip,
        details=_sanitise_details(details),
    )
    db.add(entry)
    return entry


__all__ = ["add_audit_log"]
