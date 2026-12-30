"""Authentication, MFA, API keys, password resets, invitations, and account lifecycle.

Registration creates an organisation plus its owner. Everything else in the
API requires a valid access token or scoped API key, and every query is
filtered by the ``org_id`` carried in that principal.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from config import settings
from core import passwords
from core.audit import add_audit_log
from core.crypto import DecryptionError, decrypt_secret, encrypt_secret
from core.deps import (
    AdminDep,
    CurrentUserDep,
    DbDep,
    OwnerSessionDep,
    SessionUserDep,
)
from core.mfa import (
    claim_totp_step,
    generate_backup_codes,
    generate_totp_secret,
    provisioning_uri,
    verify_and_consume_backup_code,
    verify_totp_step,
)
from core.passwords import assert_not_breached
from core.ratelimit import (
    LOGIN_ACCOUNT,
    LOGIN_IP,
    MFA_ACCOUNT,
    MFA_IP,
    PASSWORD_RESET_ACCOUNT,
    PASSWORD_RESET_IP,
    PASSWORD_USER,
    REFRESH_IP,
    REGISTER_IP,
    RateLimit,
    account_identity,
    assert_under,
    clear_failures,
    record_failure,
)
from core.security import (
    InvalidTokenError,
    clear_refresh_cookie,
    create_access_token,
    create_mfa_token,
    create_refresh_token,
    decode_token,
    hash_password,
    set_refresh_cookie,
    verify_password,
)
from models import (
    ApiKey,
    DomainVerification,
    Organisation,
    OrgInvitation,
    PasswordResetToken,
    RefreshSession,
    Report,
    User,
    UserRole,
)
from models.api_key import generate_api_key
from models.invitation import generate_invite_token, hash_invite_token
from models.password_reset import generate_reset_token, hash_reset_token
from models.refresh_session import hash_refresh_token
from schemas.auth import (
    AccountDeleteRequest,
    ApiKeyCreate,
    ApiKeyCreatedOut,
    ApiKeyOut,
    InvitationAcceptRequest,
    InvitationCreate,
    InvitationCreatedOut,
    InvitationOut,
    LoginRequest,
    LogoutRequest,
    MfaBackupCodesOut,
    MfaChallengeOut,
    MfaConfirmRequest,
    MfaDisableRequest,
    MfaLoginVerifyRequest,
    MfaSetupOut,
    OrganisationDeleteRequest,
    OrganisationOut,
    PasswordChange,
    PasswordForgotRequest,
    PasswordResetConfirm,
    RefreshRequest,
    RegisterRequest,
    SlackWebhookUpdate,
    TokenPair,
    UserInvite,
    UserOut,
    UserRoleUpdate,
)
from schemas.common import Message
from services import mailer

router = APIRouter(prefix="/api/auth", tags=["auth"])

_INVALID_CREDENTIALS = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Incorrect email or password",
    headers={"WWW-Authenticate": "Bearer"},
)

_REFRESH_INVALID = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token"
)


async def _issue_tokens(user: User, db: DbDep, response: Response | None = None) -> TokenPair:
    """Mint an access/refresh pair, persist the refresh session, and set cookie."""
    kwargs = {
        "user_id": user.id,
        "org_id": user.org_id,
        "role": user.role.value,
        "token_version": user.token_version,
    }
    refresh_token = create_refresh_token(**kwargs)
    db.add(
        RefreshSession(
            user_id=user.id,
            org_id=user.org_id,
            token_hash=hash_refresh_token(refresh_token),
            expires_at=datetime.now(timezone.utc)
            + timedelta(days=settings.refresh_token_expire_days),
        )
    )
    await db.commit()
    if response is not None:
        set_refresh_cookie(response, refresh_token)
    return TokenPair(
        access_token=create_access_token(**kwargs),
        refresh_token=refresh_token,
        expires_in=settings.access_token_expire_minutes * 60,
    )


async def _revoke_family(db: DbDep, session: RefreshSession) -> None:
    now = datetime.now(timezone.utc)
    rows = await db.scalars(
        select(RefreshSession).where(
            RefreshSession.family_id == session.family_id,
            RefreshSession.revoked_at.is_(None),
        )
    )
    for row in rows:
        row.revoked_at = now


async def _revoke_user_sessions(db: DbDep, user_id: uuid.UUID) -> None:
    now = datetime.now(timezone.utc)
    rows = await db.scalars(
        select(RefreshSession).where(
            RefreshSession.user_id == user_id,
            RefreshSession.revoked_at.is_(None),
        )
    )
    for row in rows:
        row.revoked_at = now


async def _verify_user_mfa(user: User, code: str) -> bool:
    """Validate either a fresh TOTP code (replay-protected) or a one-time backup code."""
    if not user.mfa_secret_encrypted:
        return False
    try:
        secret = decrypt_secret(user.mfa_secret_encrypted)
    except DecryptionError:
        return False

    step = verify_totp_step(secret, code)
    if step is not None:
        return await claim_totp_step(str(user.id), step)

    ok, remaining = verify_and_consume_backup_code(
        list(user.mfa_backup_codes or []), code
    )
    if ok:
        user.mfa_backup_codes = remaining
        return True
    return False


def _account_tokens(email: str, full_name: str | None) -> tuple[str, ...]:
    local, _, domain = email.partition("@")
    parts = [p for p in local.lower().replace(".", "-").split("-") if len(p) >= 3]
    parts.extend(p for p in domain.lower().split(".") if len(p) > 3)
    if full_name:
        parts.extend(p.lower() for p in full_name.split() if len(p) >= 3)
    return tuple(parts)


@router.post(
    "/register",
    response_model=TokenPair,
    status_code=status.HTTP_201_CREATED,
    summary="Create an organisation and its owner account",
    dependencies=[Depends(RateLimit(REGISTER_IP))],
)
async def register(
    body: RegisterRequest, request: Request, response: Response, db: DbDep
) -> TokenPair:
    await assert_not_breached(body.password)

    existing = await db.scalar(
        select(User).where(func.lower(User.email) == body.email.lower())
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Unable to register with those details",
        )

    org = Organisation(
        name=body.org_name.strip(),
        domain=body.domain,
        verified_domains=[],
    )
    db.add(org)
    await db.flush()

    user = User(
        org_id=org.id,
        email=body.email.lower(),
        full_name=body.full_name,
        role=UserRole.OWNER,
        password_hash=hash_password(body.password),
    )
    db.add(user)
    await db.flush()

    db.add(
        DomainVerification(
            org_id=org.id,
            created_by=user.id,
            domain=body.domain,
        )
    )
    add_audit_log(
        db,
        org_id=org.id,
        action="auth.registered",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
        details={"domain": body.domain, "org_name": org.name},
    )

    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Unable to register with those details",
        ) from exc

    await db.refresh(user)
    return await _issue_tokens(user, db, response)


@router.post(
    "/login",
    response_model=TokenPair | MfaChallengeOut,
    summary="Exchange credentials for tokens (or MFA challenge)",
    dependencies=[Depends(RateLimit(LOGIN_IP))],
)
async def login(
    body: LoginRequest, request: Request, response: Response, db: DbDep
) -> TokenPair | JSONResponse:
    identity = account_identity(body.email)
    await assert_under(LOGIN_ACCOUNT, identity)

    user = await db.scalar(select(User).where(func.lower(User.email) == body.email.lower()))

    password_ok = verify_password(
        body.password,
        user.password_hash if user else "$2b$12$" + "." * 53,
    )
    if user is None or not password_ok:
        await record_failure(LOGIN_ACCOUNT, identity)
        raise _INVALID_CREDENTIALS
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="This account has been disabled"
        )

    await clear_failures(LOGIN_ACCOUNT, identity)

    if user.mfa_enabled:
        mfa_identity = account_identity(str(user.id))
        await assert_under(MFA_ACCOUNT, mfa_identity)
        if not body.mfa_code:
            challenge = MfaChallengeOut(
                mfa_required=True,
                mfa_token=create_mfa_token(
                    user_id=user.id,
                    org_id=user.org_id,
                    role=user.role.value,
                    token_version=user.token_version,
                ),
                expires_in=300,
            )
            return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content=challenge.model_dump())

        if not await _verify_user_mfa(user, body.mfa_code):
            await record_failure(MFA_ACCOUNT, mfa_identity)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid two-factor authentication code",
                headers={"WWW-Authenticate": "Bearer"},
            )
        await clear_failures(MFA_ACCOUNT, mfa_identity)

    user.last_login_at = datetime.now(timezone.utc)
    add_audit_log(
        db,
        org_id=user.org_id,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
        details={"mfa_used": user.mfa_enabled},
    )
    await db.commit()
    await db.refresh(user)
    return await _issue_tokens(user, db, response)


@router.post(
    "/login/mfa",
    response_model=TokenPair,
    summary="Complete MFA sign-in with a TOTP or backup recovery code",
    dependencies=[Depends(RateLimit(MFA_IP))],
)
async def login_mfa(
    body: MfaLoginVerifyRequest, request: Request, response: Response, db: DbDep
) -> TokenPair:
    try:
        payload = decode_token(body.mfa_token, expect="mfa")
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid MFA challenge token: {exc}",
        ) from exc

    user = await db.scalar(select(User).where(User.id == payload.user_id))
    if (
        user is None
        or not user.is_active
        or user.org_id != payload.org_id
        or user.token_version != payload.token_version
        or not user.mfa_enabled
    ):
        raise _INVALID_CREDENTIALS

    mfa_identity = account_identity(str(user.id))
    await assert_under(MFA_ACCOUNT, mfa_identity)

    if not await _verify_user_mfa(user, body.code):
        await record_failure(MFA_ACCOUNT, mfa_identity)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid two-factor authentication code",
        )

    await clear_failures(MFA_ACCOUNT, mfa_identity)
    user.last_login_at = datetime.now(timezone.utc)
    add_audit_log(
        db,
        org_id=user.org_id,
        action="auth.mfa_login",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
    )
    await db.commit()
    await db.refresh(user)
    return await _issue_tokens(user, db, response)


@router.post(
    "/refresh",
    response_model=TokenPair,
    summary="Rotate an expiring access token",
    dependencies=[Depends(RateLimit(REFRESH_IP))],
)
async def refresh(
    request: Request,
    response: Response,
    db: DbDep,
    body: RefreshRequest | None = Body(default=None),
) -> TokenPair:
    raw_token = (body.refresh_token if body else None) or request.cookies.get(
        settings.refresh_cookie_name
    )
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing refresh token",
        )
    try:
        payload = decode_token(raw_token, expect="refresh")
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid refresh token: {exc}"
        ) from exc

    session = await db.scalar(
        select(RefreshSession)
        .where(RefreshSession.token_hash == hash_refresh_token(raw_token))
        .with_for_update()
    )

    user = await db.scalar(select(User).where(User.id == payload.user_id))
    if user is None or not user.is_active or user.org_id != payload.org_id:
        if session is not None:
            await _revoke_family(db, session)
            await db.commit()
        raise _INVALID_CREDENTIALS
    if user.token_version != payload.token_version:
        if session is not None:
            await _revoke_family(db, session)
            await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked; please sign in again",
        )

    if session is None:
        raise _REFRESH_INVALID

    now = datetime.now(timezone.utc)
    if session.revoked_at is not None:
        await _revoke_family(db, session)
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token reuse detected — this session has been revoked",
        )

    if session.expires_at <= now:
        session.revoked_at = now
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token has expired"
        )

    session.last_used_at = now

    kwargs = {
        "user_id": user.id,
        "org_id": user.org_id,
        "role": user.role.value,
        "token_version": user.token_version,
    }
    new_refresh = create_refresh_token(**kwargs)
    replacement = RefreshSession(
        id=uuid.uuid4(),
        user_id=user.id,
        org_id=user.org_id,
        token_hash=hash_refresh_token(new_refresh),
        family_id=session.family_id,
        expires_at=now + timedelta(days=settings.refresh_token_expire_days),
    )
    db.add(replacement)
    await db.flush()
    session.revoked_at = now
    session.replaced_by = replacement.id
    await db.commit()

    set_refresh_cookie(response, new_refresh)
    return TokenPair(
        access_token=create_access_token(**kwargs),
        refresh_token=new_refresh,
        expires_in=settings.access_token_expire_minutes * 60,
    )


@router.post("/logout", response_model=Message, summary="Sign out this device")
async def logout(
    request: Request,
    response: Response,
    db: DbDep,
    body: LogoutRequest | None = Body(default=None),
) -> Message:
    raw_token = (body.refresh_token if body else None) or request.cookies.get(
        settings.refresh_cookie_name
    )
    if raw_token:
        session = await db.scalar(
            select(RefreshSession).where(
                RefreshSession.token_hash == hash_refresh_token(raw_token)
            )
        )
        if session is not None and session.revoked_at is None:
            session.revoked_at = datetime.now(timezone.utc)
            await db.commit()
    clear_refresh_cookie(response)
    return Message(detail="Signed out.")


@router.get("/me", response_model=UserOut, summary="Current user")
async def me(current: CurrentUserDep, db: DbDep) -> User:
    user = await db.scalar(
        select(User).where(User.id == current.id, User.org_id == current.org_id)
    )
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return user


@router.delete("/me", response_model=Message, summary="Permanently delete your user account")
async def delete_my_account(
    body: AccountDeleteRequest,
    request: Request,
    current: SessionUserDep,
    db: DbDep,
) -> Message:
    user = await db.scalar(
        select(User).where(User.id == current.id, User.org_id == current.org_id)
    )
    if user is None or not verify_password(body.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect"
        )

    if user.role == UserRole.OWNER:
        other_owners = await db.scalar(
            select(func.count(User.id)).where(
                User.org_id == current.org_id,
                User.role == UserRole.OWNER,
                User.is_active.is_(True),
                User.id != user.id,
            )
        )
        if (other_owners or 0) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "You are the sole active owner of this organisation. "
                    "Transfer ownership to another member or delete the organisation instead."
                ),
            )

    await _revoke_user_sessions(db, user.id)
    add_audit_log(
        db,
        org_id=current.org_id,
        action="account.deleted",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
    )
    await db.delete(user)
    await db.commit()
    return Message(detail="Your account has been permanently deleted.")


@router.get("/organisation", response_model=OrganisationOut, summary="Current organisation")
async def my_organisation(current: CurrentUserDep, db: DbDep) -> OrganisationOut:
    org = await db.scalar(select(Organisation).where(Organisation.id == current.org_id))
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organisation not found")
    return OrganisationOut.from_org(org)


@router.delete(
    "/organisation",
    response_model=Message,
    summary="Permanently delete the organisation and all data (Owner only)",
)
async def delete_organisation(
    body: OrganisationDeleteRequest,
    current: OwnerSessionDep,
    db: DbDep,
) -> Message:
    user = await db.scalar(
        select(User).where(User.id == current.id, User.org_id == current.org_id)
    )
    if user is None or not verify_password(body.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect"
        )

    org = await db.scalar(select(Organisation).where(Organisation.id == current.org_id))
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organisation not found")
    if body.confirm_org_name.strip() != org.name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Organisation confirmation name does not match",
        )

    report_paths = list(
        await db.scalars(select(Report.file_path).where(Report.org_id == org.id))
    )
    base_dir = Path(settings.report_output_dir).resolve()
    for raw_path in report_paths:
        if not raw_path:
            continue
        try:
            candidate = Path(raw_path).resolve()
            if candidate.is_relative_to(base_dir):
                candidate.unlink(missing_ok=True)
        except OSError:
            pass

    await db.delete(org)
    await db.commit()
    return Message(detail="Organisation and all associated records have been permanently deleted.")


@router.put(
    "/organisation/slack-webhook",
    response_model=OrganisationOut,
    summary="Set or clear the Slack alert webhook",
)
async def set_slack_webhook(
    body: SlackWebhookUpdate, request: Request, current: AdminDep, db: DbDep
) -> OrganisationOut:
    org = await db.scalar(select(Organisation).where(Organisation.id == current.org_id))
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organisation not found")

    org.slack_webhook_url = body.webhook_url
    add_audit_log(
        db,
        org_id=current.org_id,
        action="alert.slack_webhook_updated",
        resource_type="organisation",
        resource_id=org.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"configured": bool(body.webhook_url)},
    )
    await db.commit()
    await db.refresh(org)
    return OrganisationOut.from_org(org)


@router.post(
    "/organisation/slack-webhook/test",
    response_model=Message,
    summary="Send a test message to the configured Slack webhook",
)
async def test_slack_webhook(current: AdminDep, db: DbDep) -> Message:
    org = await db.scalar(select(Organisation).where(Organisation.id == current.org_id))
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organisation not found")
    if not org.slack_webhook_url:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No Slack webhook is configured for this organisation",
        )

    from workers.notifier import post as slack_post

    payload = {
        "text": f"SurfaceWatch test alert — {org.name}",
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*SurfaceWatch is connected.*\n"
                        f"Critical findings for *{org.name}* will be posted here. "
                        f"This is a test message — no action is needed."
                    ),
                },
            }
        ],
    }

    delivered = await run_in_threadpool(slack_post, org.slack_webhook_url, payload)
    if not delivered:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=(
                "Slack rejected the message. The webhook may have been revoked — "
                "generate a new one in Slack and save it again."
            ),
        )
    return Message(detail="Test message delivered to Slack.")


@router.post("/password", response_model=Message, summary="Change your password")
async def change_password(
    body: PasswordChange, request: Request, current: SessionUserDep, db: DbDep
) -> Message:
    identity = account_identity(str(current.id))
    await assert_under(PASSWORD_USER, identity)

    user = await db.scalar(
        select(User).where(User.id == current.id, User.org_id == current.org_id)
    )
    if user is None or not verify_password(body.current_password, user.password_hash):
        await record_failure(PASSWORD_USER, identity)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect"
        )

    await assert_not_breached(body.new_password)

    await clear_failures(PASSWORD_USER, identity)
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1
    await _revoke_user_sessions(db, user.id)
    add_audit_log(
        db,
        org_id=current.org_id,
        action="auth.password_changed",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
    )
    await db.commit()
    return Message(detail="Password updated. Existing sessions have been signed out.")


@router.post(
    "/password/forgot",
    response_model=Message,
    summary="Request a password reset email",
    dependencies=[Depends(RateLimit(PASSWORD_RESET_IP))],
)
async def forgot_password(
    body: PasswordForgotRequest, request: Request, db: DbDep
) -> Message:
    identity = account_identity(body.email)
    await assert_under(PASSWORD_RESET_ACCOUNT, identity)
    await record_failure(PASSWORD_RESET_ACCOUNT, identity)

    user = await db.scalar(select(User).where(func.lower(User.email) == body.email.lower()))
    if user is not None and user.is_active:
        now = datetime.now(timezone.utc)
        existing_tokens = await db.scalars(
            select(PasswordResetToken).where(
                PasswordResetToken.user_id == user.id,
                PasswordResetToken.used_at.is_(None),
            )
        )
        for tok in existing_tokens:
            tok.used_at = now

        raw_token, token_hash = generate_reset_token()
        db.add(
            PasswordResetToken(
                user_id=user.id,
                org_id=user.org_id,
                token_hash=token_hash,
                expires_at=now + timedelta(minutes=settings.password_reset_expire_minutes),
            )
        )
        add_audit_log(
            db,
            org_id=user.org_id,
            action="auth.password_reset_requested",
            resource_type="user",
            resource_id=user.id,
            actor_user_id=user.id,
            actor_email=user.email,
            request=request,
        )
        await db.commit()

        reset_url = f"{settings.app_public_url.rstrip('/')}/reset-password?token={quote(raw_token)}"
        await run_in_threadpool(
            mailer.send_password_reset_email,
            to=user.email,
            reset_url=reset_url,
            ttl_minutes=settings.password_reset_expire_minutes,
        )

    return Message(
        detail="If an active account exists for that email, reset instructions have been sent."
    )


@router.post(
    "/password/reset",
    response_model=Message,
    summary="Complete a password reset using a one-time token",
    dependencies=[Depends(RateLimit(PASSWORD_RESET_IP))],
)
async def reset_password(
    body: PasswordResetConfirm, request: Request, db: DbDep
) -> Message:
    token_row = await db.scalar(
        select(PasswordResetToken)
        .where(PasswordResetToken.token_hash == hash_reset_token(body.token))
        .with_for_update()
    )
    now = datetime.now(timezone.utc)
    if (
        token_row is None
        or token_row.used_at is not None
        or token_row.expires_at <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset link is invalid or has expired",
        )

    user = await db.scalar(select(User).where(User.id == token_row.user_id))
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset link is invalid or has expired",
        )

    problem = passwords.check(
        body.new_password, context=_account_tokens(user.email, user.full_name)
    )
    if problem is not None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=problem
        )
    await assert_not_breached(body.new_password)

    token_row.used_at = now
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1
    await _revoke_user_sessions(db, user.id)
    add_audit_log(
        db,
        org_id=user.org_id,
        action="auth.password_reset_completed",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
    )
    await db.commit()
    return Message(detail="Password updated. You can now sign in with your new password.")


# --- Multi-factor authentication (TOTP + backup codes) ---------------------


@router.post("/mfa/setup", response_model=MfaSetupOut, summary="Begin TOTP MFA enrolment")
async def setup_mfa(request: Request, current: SessionUserDep, db: DbDep) -> MfaSetupOut:
    user = await db.scalar(
        select(User).where(User.id == current.id, User.org_id == current.org_id)
    )
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Two-factor authentication is already enabled",
        )

    secret = generate_totp_secret()
    user.mfa_pending_secret_encrypted = encrypt_secret(secret)
    add_audit_log(
        db,
        org_id=current.org_id,
        action="auth.mfa_setup_started",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
    )
    await db.commit()

    return MfaSetupOut(
        secret=secret,
        otpauth_uri=provisioning_uri(secret=secret, email=user.email),
        issuer=settings.mfa_issuer_name,
        account=user.email,
    )


@router.post(
    "/mfa/enable",
    response_model=MfaBackupCodesOut,
    summary="Confirm TOTP setup and activate MFA",
)
async def enable_mfa(
    body: MfaConfirmRequest, request: Request, current: SessionUserDep, db: DbDep
) -> MfaBackupCodesOut:
    user = await db.scalar(
        select(User).where(User.id == current.id, User.org_id == current.org_id)
    )
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if not user.mfa_pending_secret_encrypted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Start MFA setup first before confirming a code",
        )

    try:
        secret = decrypt_secret(user.mfa_pending_secret_encrypted)
    except DecryptionError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pending MFA setup expired; start setup again",
        ) from exc

    step = verify_totp_step(secret, body.code)
    if step is None or not await claim_totp_step(str(user.id), step):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code from your authenticator app",
        )

    plain_codes, hashed_codes = generate_backup_codes()
    user.mfa_secret_encrypted = user.mfa_pending_secret_encrypted
    user.mfa_pending_secret_encrypted = None
    user.mfa_enabled = True
    user.mfa_verified_at = datetime.now(timezone.utc)
    user.mfa_backup_codes = hashed_codes
    add_audit_log(
        db,
        org_id=current.org_id,
        action="auth.mfa_enabled",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
    )
    await db.commit()
    return MfaBackupCodesOut(backup_codes=plain_codes)


@router.post("/mfa/disable", response_model=Message, summary="Disable MFA on your account")
async def disable_mfa(
    body: MfaDisableRequest, request: Request, current: SessionUserDep, db: DbDep
) -> Message:
    user = await db.scalar(
        select(User).where(User.id == current.id, User.org_id == current.org_id)
    )
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if not user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Two-factor authentication is not enabled",
        )
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect"
        )
    if not await _verify_user_mfa(user, body.code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid two-factor authentication or backup code",
        )

    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_pending_secret_encrypted = None
    user.mfa_backup_codes = []
    user.mfa_verified_at = None
    add_audit_log(
        db,
        org_id=current.org_id,
        action="auth.mfa_disabled",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
    )
    await db.commit()
    return Message(detail="Two-factor authentication has been disabled.")


@router.post(
    "/mfa/backup-codes",
    response_model=MfaBackupCodesOut,
    summary="Regenerate MFA backup recovery codes",
)
async def rotate_backup_codes(
    body: MfaConfirmRequest, request: Request, current: SessionUserDep, db: DbDep
) -> MfaBackupCodesOut:
    user = await db.scalar(
        select(User).where(User.id == current.id, User.org_id == current.org_id)
    )
    if user is None or not user.mfa_enabled or not user.mfa_secret_encrypted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enable two-factor authentication before rotating backup codes",
        )

    secret = decrypt_secret(user.mfa_secret_encrypted)
    step = verify_totp_step(secret, body.code)
    if step is None or not await claim_totp_step(str(user.id), step):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid authenticator code",
        )

    plain_codes, hashed_codes = generate_backup_codes()
    user.mfa_backup_codes = hashed_codes
    add_audit_log(
        db,
        org_id=current.org_id,
        action="auth.mfa_backup_codes_rotated",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
    )
    await db.commit()
    return MfaBackupCodesOut(backup_codes=plain_codes)


# --- Programmatic API keys --------------------------------------------------


@router.get("/api-keys", response_model=list[ApiKeyOut], summary="List API keys")
async def list_api_keys(current: SessionUserDep, db: DbDep) -> list[ApiKey]:
    conditions = [ApiKey.org_id == current.org_id]
    if not current.role.at_least(UserRole.ADMIN):
        conditions.append(ApiKey.user_id == current.id)
    rows = await db.scalars(select(ApiKey).where(*conditions).order_by(ApiKey.created_at.desc()))
    return list(rows)


@router.post(
    "/api-keys",
    response_model=ApiKeyCreatedOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a scoped API key",
)
async def create_api_key(
    body: ApiKeyCreate, request: Request, current: SessionUserDep, db: DbDep
) -> ApiKeyCreatedOut:
    if not current.role.at_least(body.role):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot create an API key with a higher role than your own",
        )

    raw_key, prefix, key_hash = generate_api_key()
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=body.expires_in_days)
        if body.expires_in_days is not None
        else None
    )
    row = ApiKey(
        org_id=current.org_id,
        user_id=current.id,
        name=body.name.strip(),
        prefix=prefix,
        key_hash=key_hash,
        role=body.role,
        expires_at=expires_at,
    )
    db.add(row)
    await db.flush()
    add_audit_log(
        db,
        org_id=current.org_id,
        action="api_key.created",
        resource_type="api_key",
        resource_id=row.id,
        actor_user_id=current.id,
        actor_email=current.email,
        request=request,
        details={"name": row.name, "role": row.role.value, "prefix": row.prefix},
    )
    await db.commit()
    await db.refresh(row)

    base = ApiKeyOut.model_validate(row).model_dump()
    return ApiKeyCreatedOut(**base, api_key=raw_key)


@router.delete("/api-keys/{key_id}", response_model=Message, summary="Revoke an API key")
async def revoke_api_key(
    key_id: uuid.UUID, request: Request, current: SessionUserDep, db: DbDep
) -> Message:
    row = await db.scalar(
        select(ApiKey).where(ApiKey.id == key_id, ApiKey.org_id == current.org_id)
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
    if row.user_id != current.id and not current.role.at_least(UserRole.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Cannot revoke another user's API key"
        )

    if row.revoked_at is None:
        row.revoked_at = datetime.now(timezone.utc)
        add_audit_log(
            db,
            org_id=current.org_id,
            action="api_key.revoked",
            resource_type="api_key",
            resource_id=row.id,
            actor_user_id=current.id,
            actor_email=current.email,
            request=request,
            details={"name": row.name, "prefix": row.prefix},
        )
        await db.commit()
    return Message(detail=f"API key '{row.name}' revoked.")


# --- Team management & invitations (admin+) ---------------------------------


@router.get("/users", response_model=list[UserOut], summary="List users in your organisation")
async def list_users(current: CurrentUserDep, db: DbDep) -> list[User]:
    result = await db.scalars(
        select(User).where(User.org_id == current.org_id).order_by(User.created_at)
    )
    return list(result)


@router.post(
    "/users",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    summary="Add a user to your organisation",
)
async def invite_user(
    body: UserInvite, request: Request, current: AdminDep, db: DbDep
) -> User:
    await assert_not_breached(body.password)

    if body.role == UserRole.OWNER and current.role != UserRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an owner can grant the owner role",
        )

    user = User(
        org_id=current.org_id,
        email=body.email.lower(),
        full_name=body.full_name,
        role=body.role,
        password_hash=hash_password(body.password),
    )
    db.add(user)
    await db.flush()
    add_audit_log(
        db,
        org_id=current.org_id,
        action="team.user_created",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"email": user.email, "role": user.role.value},
    )
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with that email already exists in this organisation",
        ) from exc

    await db.refresh(user)
    return user


@router.patch(
    "/users/{user_id}/role",
    response_model=UserOut,
    summary="Change a team member's role",
)
async def update_user_role(
    user_id: uuid.UUID,
    body: UserRoleUpdate,
    request: Request,
    current: AdminDep,
    db: DbDep,
) -> User:
    if user_id == current.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot change your own role",
        )

    user = await db.scalar(
        select(User).where(User.id == user_id, User.org_id == current.org_id)
    )
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if (user.role == UserRole.OWNER or body.role == UserRole.OWNER) and (
        current.role != UserRole.OWNER or current.auth_method != "jwt"
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an interactive owner session can grant or revoke the owner role",
        )

    previous_role = user.role
    user.role = body.role
    add_audit_log(
        db,
        org_id=current.org_id,
        action="team.role_changed",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={
            "email": user.email,
            "previous_role": previous_role.value,
            "new_role": body.role.value,
        },
    )
    await db.commit()
    await db.refresh(user)
    return user


@router.delete(
    "/users/{user_id}", response_model=Message, summary="Deactivate a user"
)
async def deactivate_user(
    user_id: uuid.UUID, request: Request, current: AdminDep, db: DbDep
) -> Message:
    if user_id == current.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="You cannot deactivate yourself"
        )

    user = await db.scalar(
        select(User).where(User.id == user_id, User.org_id == current.org_id)
    )
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if user.role == UserRole.OWNER and current.role != UserRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Only an owner can remove an owner"
        )

    user.is_active = False
    user.token_version += 1
    await _revoke_user_sessions(db, user.id)
    add_audit_log(
        db,
        org_id=current.org_id,
        action="team.user_deactivated",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"email": user.email},
    )
    await db.commit()
    return Message(detail=f"{user.email} has been deactivated")


@router.get(
    "/invitations",
    response_model=list[InvitationOut],
    summary="List organisation email invitations",
)
async def list_invitations(current: AdminDep, db: DbDep) -> list[OrgInvitation]:
    rows = await db.scalars(
        select(OrgInvitation)
        .where(OrgInvitation.org_id == current.org_id)
        .order_by(OrgInvitation.created_at.desc())
    )
    return list(rows)


@router.post(
    "/invitations",
    response_model=InvitationCreatedOut,
    status_code=status.HTTP_201_CREATED,
    summary="Invite a user by email",
)
async def create_invitation(
    body: InvitationCreate, request: Request, current: AdminDep, db: DbDep
) -> InvitationCreatedOut:
    if body.role == UserRole.OWNER and current.role != UserRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an owner can grant the owner role",
        )

    email_lower = body.email.lower()
    existing = await db.scalar(
        select(User).where(func.lower(User.email) == email_lower)
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with that email address already exists",
        )

    org = await db.scalar(select(Organisation).where(Organisation.id == current.org_id))
    org_name = org.name if org else "SurfaceWatch"
    now = datetime.now(timezone.utc)

    prior = await db.scalars(
        select(OrgInvitation).where(
            OrgInvitation.org_id == current.org_id,
            func.lower(OrgInvitation.email) == email_lower,
            OrgInvitation.accepted_at.is_(None),
            OrgInvitation.revoked_at.is_(None),
        )
    )
    for row in prior:
        row.revoked_at = now

    raw_token, token_hash = generate_invite_token()
    invitation = OrgInvitation(
        org_id=current.org_id,
        invited_by=current.id,
        email=email_lower,
        full_name=body.full_name,
        role=body.role,
        token_hash=token_hash,
        expires_at=now + timedelta(days=settings.invite_expire_days),
    )
    db.add(invitation)
    await db.flush()
    add_audit_log(
        db,
        org_id=current.org_id,
        action="team.invitation_created",
        resource_type="invitation",
        resource_id=invitation.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"email": email_lower, "role": body.role.value},
    )
    await db.commit()
    await db.refresh(invitation)

    accept_url = f"{settings.app_public_url.rstrip('/')}/accept-invite?token={quote(raw_token)}"
    email_sent = await run_in_threadpool(
        mailer.send_invitation_email,
        to=email_lower,
        org_name=org_name,
        inviter_email=current.email,
        role=body.role.value,
        accept_url=accept_url,
        expire_days=settings.invite_expire_days,
    )

    out = InvitationCreatedOut.model_validate(invitation)
    out.email_sent = email_sent
    out.invite_url = None if email_sent else accept_url
    return out


@router.delete(
    "/invitations/{invite_id}",
    response_model=Message,
    summary="Revoke a pending invitation",
)
async def revoke_invitation(
    invite_id: uuid.UUID, request: Request, current: AdminDep, db: DbDep
) -> Message:
    invitation = await db.scalar(
        select(OrgInvitation).where(
            OrgInvitation.id == invite_id, OrgInvitation.org_id == current.org_id
        )
    )
    if invitation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Invitation not found"
        )
    if invitation.accepted_at is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invitation was already accepted"
        )

    if invitation.revoked_at is None:
        invitation.revoked_at = datetime.now(timezone.utc)
        add_audit_log(
            db,
            org_id=current.org_id,
            action="team.invitation_revoked",
            resource_type="invitation",
            resource_id=invitation.id,
            actor_user_id=current.id,
            actor_email=current.email,
            actor_type=current.auth_method,
            request=request,
            details={"email": invitation.email},
        )
        await db.commit()
    return Message(detail=f"Invitation for {invitation.email} revoked.")


@router.post(
    "/invitations/accept",
    response_model=TokenPair,
    status_code=status.HTTP_201_CREATED,
    summary="Accept an email invitation and create your account",
    dependencies=[Depends(RateLimit(REGISTER_IP))],
)
async def accept_invitation(
    body: InvitationAcceptRequest, request: Request, response: Response, db: DbDep
) -> TokenPair:
    invitation = await db.scalar(
        select(OrgInvitation)
        .where(OrgInvitation.token_hash == hash_invite_token(body.token))
        .with_for_update()
    )
    now = datetime.now(timezone.utc)
    if (
        invitation is None
        or invitation.revoked_at is not None
        or invitation.accepted_at is not None
        or invitation.expires_at <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invitation link is invalid, revoked, or expired",
        )

    existing = await db.scalar(
        select(User).where(func.lower(User.email) == invitation.email.lower())
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        )

    chosen_name = body.full_name or invitation.full_name
    problem = passwords.check(
        body.password, context=_account_tokens(invitation.email, chosen_name)
    )
    if problem is not None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=problem
        )
    await assert_not_breached(body.password)

    user = User(
        org_id=invitation.org_id,
        email=invitation.email.lower(),
        full_name=chosen_name,
        role=invitation.role,
        password_hash=hash_password(body.password),
    )
    db.add(user)
    await db.flush()
    invitation.accepted_at = now
    add_audit_log(
        db,
        org_id=invitation.org_id,
        action="team.invitation_accepted",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        actor_email=user.email,
        request=request,
        details={"role": user.role.value, "invitation_id": str(invitation.id)},
    )
    await db.commit()
    await db.refresh(user)
    return await _issue_tokens(user, db, response)
