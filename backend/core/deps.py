"""Shared FastAPI dependencies.

The org-isolation contract lives here: route handlers never receive a raw
``org_id`` from the client. They receive a ``CurrentUser`` whose ``org_id``
came from a signed token and was re-verified against the database row, and
every query filters on it.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Header, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.security import InvalidTokenError, decode_token
from db.database import AsyncSessionLocal, get_db
from models import ApiKey, User, UserRole
from models.api_key import API_KEY_PREFIX, hash_api_key
from models.base import utcnow

_bearer = HTTPBearer(auto_error=False, description="JWT access token or API key")

_UNAUTHENTICATED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated",
    headers={"WWW-Authenticate": "Bearer"},
)


@dataclass(frozen=True, slots=True)
class CurrentUser:
    """Authenticated principal. ``org_id`` is the tenant scope for all queries."""

    id: uuid.UUID
    org_id: uuid.UUID
    email: str
    role: UserRole
    auth_method: Literal["jwt", "api_key"] = "jwt"
    api_key_id: uuid.UUID | None = None

    def require_role(self, minimum: UserRole) -> None:
        if not self.role.at_least(minimum):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires {minimum.value} role or higher",
            )

    def owns(self, org_id: uuid.UUID | None) -> bool:
        return org_id is not None and org_id == self.org_id


async def _resolve_user(token: str, db: AsyncSession) -> CurrentUser:
    try:
        payload = decode_token(token, expect="access")
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = await db.scalar(select(User).where(User.id == payload.user_id))
    if user is None or not user.is_active:
        raise _UNAUTHENTICATED

    # Defence in depth: a token whose org claim no longer matches the stored
    # row (moved user, tampered token, rotated tenant) is rejected outright.
    if user.org_id != payload.org_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token organisation mismatch",
        )

    # Password change / forced logout invalidates outstanding tokens.
    if user.token_version != payload.token_version:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked; please sign in again",
        )

    return CurrentUser(id=user.id, org_id=user.org_id, email=user.email, role=user.role)


async def _resolve_api_key(raw_key: str, db: AsyncSession) -> CurrentUser:
    key = await db.scalar(
        select(ApiKey).where(ApiKey.key_hash == hash_api_key(raw_key))
    )
    if key is None or key.revoked_at is not None:
        raise _UNAUTHENTICATED

    now = utcnow()
    if key.expires_at is not None and key.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="API key has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = await db.scalar(select(User).where(User.id == key.user_id))
    if user is None or not user.is_active or user.org_id != key.org_id:
        raise _UNAUTHENTICATED

    # Cap effective role to the user's current role so demoting an admin also
    # caps any API keys they minted previously.
    effective_role = key.role if user.role.at_least(key.role) else user.role

    # Throttle last_used_at writes to avoid a row lock on every API request.
    if key.last_used_at is None or (now - key.last_used_at) > timedelta(seconds=60):
        key.last_used_at = now
        await db.commit()

    return CurrentUser(
        id=user.id,
        org_id=user.org_id,
        email=user.email,
        role=effective_role,
        auth_method="api_key",
        api_key_id=key.id,
    )


async def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    db: Annotated[AsyncSession, Depends(get_db)],
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> CurrentUser:
    raw = x_api_key.strip() if x_api_key else None
    if not raw and credentials and credentials.credentials:
        raw = credentials.credentials.strip()
    if not raw:
        raise _UNAUTHENTICATED
    if raw.startswith(API_KEY_PREFIX):
        return await _resolve_api_key(raw, db)
    return await _resolve_user(raw, db)


async def require_session_user(
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> CurrentUser:
    """Reject API keys on sensitive account-security mutations."""
    if user.auth_method != "jwt":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This action requires an interactive login session rather than an API key",
        )
    return user


# --- Role gates -------------------------------------------------------------


def require_role(minimum: UserRole) -> Callable[..., Awaitable[CurrentUser]]:
    """Dependency factory enforcing a minimum role."""

    async def _guard(
        user: Annotated[CurrentUser, Depends(get_current_user)],
    ) -> CurrentUser:
        user.require_role(minimum)
        return user

    return _guard


def require_session_role(minimum: UserRole) -> Callable[..., Awaitable[CurrentUser]]:
    """Dependency factory enforcing an interactive login session + minimum role."""

    async def _guard(
        user: Annotated[CurrentUser, Depends(require_session_user)],
    ) -> CurrentUser:
        user.require_role(minimum)
        return user

    return _guard


CurrentUserDep = Annotated[CurrentUser, Depends(get_current_user)]
SessionUserDep = Annotated[CurrentUser, Depends(require_session_user)]
AnalystDep = Annotated[CurrentUser, Depends(require_role(UserRole.ANALYST))]
AdminDep = Annotated[CurrentUser, Depends(require_role(UserRole.ADMIN))]
OwnerDep = Annotated[CurrentUser, Depends(require_role(UserRole.OWNER))]
OwnerSessionDep = Annotated[CurrentUser, Depends(require_session_role(UserRole.OWNER))]
DbDep = Annotated[AsyncSession, Depends(get_db)]


# --- WebSocket auth ---------------------------------------------------------


async def authenticate_websocket(token: str | None) -> CurrentUser | None:
    """Resolve a principal for a WebSocket handshake.

    Browsers cannot set headers on ``new WebSocket()``, so the token arrives as
    a query parameter. Returns ``None`` instead of raising so the caller can
    close the socket with a proper code.
    """
    if not token:
        return None
    async with AsyncSessionLocal() as db:
        try:
            return await _resolve_user(token, db)
        except HTTPException:
            return None


# --- Pagination -------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Pagination:
    limit: int
    offset: int


def pagination(
    limit: Annotated[int, Query(ge=1, le=200, description="Max rows to return")] = 50,
    offset: Annotated[int, Query(ge=0, description="Rows to skip")] = 0,
) -> Pagination:
    return Pagination(limit=limit, offset=offset)


PaginationDep = Annotated[Pagination, Depends(pagination)]


__all__ = [
    "AdminDep",
    "AnalystDep",
    "CurrentUser",
    "CurrentUserDep",
    "DbDep",
    "OwnerDep",
    "OwnerSessionDep",
    "Pagination",
    "PaginationDep",
    "SessionUserDep",
    "authenticate_websocket",
    "get_current_user",
    "require_role",
    "require_session_role",
    "require_session_user",
]
