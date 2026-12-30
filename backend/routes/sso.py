"""OIDC Single Sign-On routes (Authorization Code + PKCE)."""

from __future__ import annotations

import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select

from config import settings
from core import events
from core.audit import add_audit_log
from core.crypto import DecryptionError, decrypt_secret, encrypt_secret
from core.deps import AdminDep, CurrentUser, DbDep, require_session_role
from core.oidc import (
    OidcError,
    build_authorize_url,
    discover_provider,
    exchange_code_and_verify,
    generate_pkce_pair,
)
from core.ratelimit import LOGIN_IP, client_ip, enforce
from core.security import create_access_token, create_refresh_token, set_refresh_cookie
from models import Organisation, RefreshSession, SsoProvider, User, UserRole
from models.refresh_session import hash_refresh_token
from schemas.auth import TokenPair
from schemas.common import Message
from schemas.sso import (
    SsoAuthorizeOut,
    SsoAuthorizeRequest,
    SsoCallbackRequest,
    SsoProviderConfigIn,
    SsoProviderOut,
)

router = APIRouter(prefix="/api/auth/sso", tags=["sso"])

_AdminSession = Depends(require_session_role(UserRole.ADMIN))
_STATE_TTL_SECONDS = 600


def _to_provider_out(row: SsoProvider) -> SsoProviderOut:
    return SsoProviderOut(
        id=row.id,
        org_id=row.org_id,
        provider_name=row.provider_name,
        issuer_url=row.issuer_url,
        client_id=row.client_id,
        client_secret_configured=bool(row.client_secret_encrypted),
        scopes=row.scopes,
        allowed_domains=list(row.allowed_domains or []),
        auto_provision=row.auto_provision,
        default_role=row.default_role,
        is_enabled=row.is_enabled,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _validated_redirect_uri(candidate: str | None) -> str:
    default_uri = f"{settings.app_public_url.rstrip('/')}/sso/callback"
    if not candidate:
        return default_uri
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid SSO redirect_uri")
    origin = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    allowed_origins = {o.rstrip("/") for o in settings.cors_origin_list}
    app_parsed = urlparse(settings.app_public_url)
    if app_parsed.scheme and app_parsed.netloc:
        allowed_origins.add(f"{app_parsed.scheme}://{app_parsed.netloc}")
    if origin not in allowed_origins:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="SSO redirect_uri origin is not in allowed frontend origins",
        )
    return candidate


@router.get("/config", response_model=SsoProviderOut | None, summary="Get organisation OIDC SSO config")
async def get_sso_config(current: AdminDep, db: DbDep) -> SsoProviderOut | None:
    row = await db.scalar(select(SsoProvider).where(SsoProvider.org_id == current.org_id))
    return _to_provider_out(row) if row is not None else None


@router.put("/config", response_model=SsoProviderOut, summary="Configure OIDC SSO for organisation")
async def upsert_sso_config(
    body: SsoProviderConfigIn,
    request: Request,
    db: DbDep,
    current: CurrentUser = _AdminSession,
) -> SsoProviderOut:
    org = await db.scalar(select(Organisation).where(Organisation.id == current.org_id))
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organisation not found")

    verified = {d.lower() for d in (org.verified_domains or [])}
    unverified = [d for d in body.allowed_domains if d not in verified]
    if unverified:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Every allowed SSO email domain must first be verified under Scanning scope: "
                + ", ".join(unverified)
            ),
        )

    row = await db.scalar(select(SsoProvider).where(SsoProvider.org_id == current.org_id))
    if row is None:
        row = SsoProvider(
            org_id=current.org_id,
            provider_name=body.provider_name.strip(),
            issuer_url=body.issuer_url,
            client_id=body.client_id.strip(),
            client_secret_encrypted=encrypt_secret(body.client_secret) if body.client_secret else None,
            scopes=body.scopes.strip() or "openid email profile",
            allowed_domains=body.allowed_domains,
            auto_provision=body.auto_provision,
            default_role=body.default_role,
            is_enabled=body.is_enabled,
        )
        db.add(row)
    else:
        row.provider_name = body.provider_name.strip()
        row.issuer_url = body.issuer_url
        row.client_id = body.client_id.strip()
        if body.client_secret is not None:
            row.client_secret_encrypted = (
                encrypt_secret(body.client_secret) if body.client_secret else None
            )
        row.scopes = body.scopes.strip() or "openid email profile"
        row.allowed_domains = body.allowed_domains
        row.auto_provision = body.auto_provision
        row.default_role = body.default_role
        row.is_enabled = body.is_enabled

    await db.flush()
    add_audit_log(
        db,
        org_id=current.org_id,
        action="sso.configured",
        resource_type="sso_provider",
        resource_id=row.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"issuer_url": row.issuer_url, "is_enabled": row.is_enabled},
    )
    await db.commit()
    await db.refresh(row)
    return _to_provider_out(row)


@router.delete("/config", response_model=Message, summary="Disable and remove OIDC SSO config")
async def delete_sso_config(
    request: Request,
    db: DbDep,
    current: CurrentUser = _AdminSession,
) -> Message:
    row = await db.scalar(select(SsoProvider).where(SsoProvider.org_id == current.org_id))
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SSO not configured")
    add_audit_log(
        db,
        org_id=current.org_id,
        action="sso.deleted",
        resource_type="sso_provider",
        resource_id=row.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
    )
    await db.delete(row)
    await db.commit()
    return Message(detail="SSO configuration removed.")


@router.post("/authorize", response_model=SsoAuthorizeOut, summary="Start OIDC PKCE login flow")
async def start_sso_login(
    body: SsoAuthorizeRequest,
    request: Request,
    db: DbDep,
) -> SsoAuthorizeOut:
    await enforce(LOGIN_IP, client_ip(request))
    raw = body.email_or_domain.strip().lower()
    domain = raw.split("@", 1)[1] if "@" in raw else raw

    rows = (
        await db.execute(
            select(SsoProvider, Organisation)
            .join(Organisation, Organisation.id == SsoProvider.org_id)
            .where(SsoProvider.is_enabled.is_(True), Organisation.is_active.is_(True))
        )
    ).all()

    matched: SsoProvider | None = None
    for provider, org in rows:
        verified = {d.lower() for d in (org.verified_domains or [])}
        if domain not in verified:
            continue
        allowed = {d.lower() for d in (provider.allowed_domains or [])}
        if not allowed or domain in allowed:
            matched = provider
            break

    if matched is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No verified SSO provider configured for this domain",
        )

    redirect_uri = _validated_redirect_uri(body.redirect_uri)
    try:
        metadata = await discover_provider(matched.issuer_url)
    except OidcError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    code_verifier, code_challenge = generate_pkce_pair()
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)

    state_payload = json.dumps(
        {
            "org_id": str(matched.org_id),
            "provider_id": str(matched.id),
            "code_verifier": code_verifier,
            "nonce": nonce,
            "redirect_uri": redirect_uri,
            "metadata": metadata,
        }
    )
    await events.async_redis().set(f"sso:state:{state}", state_payload, ex=_STATE_TTL_SECONDS)

    authorization_url = build_authorize_url(
        authorization_endpoint=metadata["authorization_endpoint"],
        client_id=matched.client_id,
        redirect_uri=redirect_uri,
        scopes=matched.scopes,
        state=state,
        nonce=nonce,
        code_challenge=code_challenge,
    )
    return SsoAuthorizeOut(
        authorization_url=authorization_url,
        state=state,
        provider_name=matched.provider_name,
    )


@router.post("/callback", response_model=TokenPair, summary="Exchange OIDC callback code for session tokens")
async def complete_sso_callback(
    body: SsoCallbackRequest,
    request: Request,
    response: Response,
    db: DbDep,
) -> TokenPair:
    await enforce(LOGIN_IP, client_ip(request))
    redis = events.async_redis()
    state_key = f"sso:state:{body.state}"

    raw_state = await redis.get(state_key)
    if raw_state is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired SSO state",
        )
    await redis.delete(state_key)

    state_data = json.loads(raw_state)
    provider = await db.scalar(
        select(SsoProvider).where(
            SsoProvider.id == uuid.UUID(state_data["provider_id"]),
            SsoProvider.is_enabled.is_(True),
        )
    )
    org = await db.scalar(select(Organisation).where(Organisation.id == uuid.UUID(state_data["org_id"])))
    if provider is None or org is None or not org.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SSO provider is unavailable",
        )

    redirect_uri = state_data["redirect_uri"]
    if body.redirect_uri and body.redirect_uri != redirect_uri:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="SSO redirect_uri mismatch")

    client_secret: str | None = None
    if provider.client_secret_encrypted:
        try:
            client_secret = decrypt_secret(provider.client_secret_encrypted)
        except DecryptionError as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Stored SSO client secret cannot be decrypted",
            ) from exc

    try:
        identity = await exchange_code_and_verify(
            metadata=state_data["metadata"],
            client_id=provider.client_id,
            client_secret=client_secret,
            code=body.code,
            code_verifier=state_data["code_verifier"],
            redirect_uri=redirect_uri,
            expected_nonce=state_data["nonce"],
        )
    except OidcError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    email_domain = identity.email.split("@", 1)[1].lower()
    verified = {d.lower() for d in (org.verified_domains or [])}
    allowed = {d.lower() for d in (provider.allowed_domains or [])}
    if email_domain not in verified or (allowed and email_domain not in allowed):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email domain is not authorised for this organisation's SSO",
        )

    user = await db.scalar(
        select(User).where(User.org_id == provider.org_id, User.oidc_subject == identity.subject)
    )
    if user is None:
        user = await db.scalar(
            select(User).where(User.org_id == provider.org_id, User.email == identity.email)
        )

    if user is None:
        if not provider.auto_provision:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User does not exist and JIT provisioning is disabled for SSO",
            )
        user = User(
            org_id=provider.org_id,
            email=identity.email,
            full_name=identity.name,
            role=provider.default_role,
            password_hash="!oidc-managed",
            oidc_subject=identity.subject,
        )
        db.add(user)
        await db.flush()
    else:
        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="User account is disabled"
            )
        if not user.oidc_subject:
            user.oidc_subject = identity.subject

    now = datetime.now(timezone.utc)
    user.last_login_at = now
    kwargs = {
        "user_id": user.id,
        "org_id": user.org_id,
        "role": user.role.value,
        "token_version": user.token_version,
    }
    refresh_token = create_refresh_token(**kwargs)
    db.add(
        RefreshSession(
            id=uuid.uuid4(),
            user_id=user.id,
            org_id=user.org_id,
            token_hash=hash_refresh_token(refresh_token),
            family_id=uuid.uuid4(),
            expires_at=now + timedelta(days=settings.refresh_token_expire_days),
        )
    )
    add_audit_log(
        db,
        org_id=user.org_id,
        action="auth.sso_login",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
        details={"issuer": identity.issuer},
    )
    await db.commit()

    set_refresh_cookie(response, refresh_token)
    return TokenPair(
        access_token=create_access_token(**kwargs),
        refresh_token=refresh_token,
        expires_in=settings.access_token_expire_minutes * 60,
    )


@router.get("/check", summary="Check if email/domain has verified SSO enabled")
async def check_sso_domain(
    email_or_domain: Annotated[str, Query(min_length=3, max_length=320)],
    db: DbDep,
) -> dict[str, Any]:
    raw = email_or_domain.strip().lower()
    domain = raw.split("@", 1)[1] if "@" in raw else raw
    rows = (
        await db.execute(
            select(SsoProvider, Organisation)
            .join(Organisation, Organisation.id == SsoProvider.org_id)
            .where(SsoProvider.is_enabled.is_(True), Organisation.is_active.is_(True))
        )
    ).all()
    for provider, org in rows:
        verified = {d.lower() for d in (org.verified_domains or [])}
        if domain not in verified:
            continue
        allowed = {d.lower() for d in (provider.allowed_domains or [])}
        if not allowed or domain in allowed:
            return {"enabled": True, "provider_name": provider.provider_name}
    return {"enabled": False, "provider_name": None}
