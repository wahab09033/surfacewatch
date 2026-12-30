"""Multi-channel notification management (Slack, Teams, Discord, Email, PagerDuty, Webhook)."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from core.audit import add_audit_log
from core.crypto import DecryptionError, decrypt_secret, encrypt_secret
from core.deps import AdminDep, CurrentUserDep, DbDep
from models import NotificationChannel, Organisation
from schemas.alert import (
    NotificationChannelCreate,
    NotificationChannelOut,
    NotificationChannelUpdate,
    _validate_channel_config,
)
from schemas.common import Message
from workers.notifier import InvalidChannelConfig, deliver_channel, redact_channel_target

router = APIRouter(prefix="/api/alerts/channels", tags=["alerts"])


async def _get_channel_or_404(
    channel_id: uuid.UUID, org_id: uuid.UUID, db: DbDep
) -> NotificationChannel:
    channel = await db.scalar(
        select(NotificationChannel).where(
            NotificationChannel.id == channel_id, NotificationChannel.org_id == org_id
        )
    )
    if channel is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Notification channel not found"
        )
    return channel


@router.get(
    "",
    response_model=list[NotificationChannelOut],
    summary="List configured notification channels",
)
async def list_channels(current: CurrentUserDep, db: DbDep) -> list[NotificationChannel]:
    rows = await db.scalars(
        select(NotificationChannel)
        .where(NotificationChannel.org_id == current.org_id)
        .order_by(NotificationChannel.created_at)
    )
    return list(rows)


@router.post(
    "",
    response_model=NotificationChannelOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a notification channel",
)
async def create_channel(
    body: NotificationChannelCreate,
    request: Request,
    current: AdminDep,
    db: DbDep,
) -> NotificationChannel:
    config = body.build_config()
    channel = NotificationChannel(
        org_id=current.org_id,
        created_by=current.id,
        name=body.name.strip(),
        channel_type=body.channel_type,
        config_encrypted=encrypt_secret(json.dumps(config)),
        target_hint=redact_channel_target(body.channel_type, config),
        min_severity=body.min_severity,
        is_enabled=body.is_enabled,
    )
    db.add(channel)
    await db.flush()

    add_audit_log(
        db,
        org_id=current.org_id,
        action="alert.channel_created",
        resource_type="notification_channel",
        resource_id=channel.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={
            "name": channel.name,
            "channel_type": channel.channel_type.value,
            "min_severity": channel.min_severity.value,
        },
    )
    await db.commit()
    await db.refresh(channel)
    return channel


@router.patch(
    "/{channel_id}",
    response_model=NotificationChannelOut,
    summary="Update a notification channel",
)
async def update_channel(
    channel_id: uuid.UUID,
    body: NotificationChannelUpdate,
    request: Request,
    current: AdminDep,
    db: DbDep,
) -> NotificationChannel:
    channel = await _get_channel_or_404(channel_id, current.org_id, db)
    data = body.model_dump(exclude_unset=True)

    if "name" in data and data["name"] is not None:
        channel.name = data["name"].strip()
    if "min_severity" in data and data["min_severity"] is not None:
        channel.min_severity = data["min_severity"]
    if "is_enabled" in data and data["is_enabled"] is not None:
        channel.is_enabled = data["is_enabled"]

    cred_fields = {"webhook_url", "signing_secret", "routing_key", "recipients"}
    if cred_fields & set(data):
        existing_cfg: dict[str, Any] = {}
        if channel.config_encrypted:
            try:
                existing_cfg = json.loads(decrypt_secret(channel.config_encrypted))
            except (DecryptionError, ValueError):
                existing_cfg = {}

        try:
            new_cfg = _validate_channel_config(
                channel.channel_type,
                webhook_url=data.get("webhook_url", existing_cfg.get("webhook_url")),
                signing_secret=data.get(
                    "signing_secret", existing_cfg.get("signing_secret")
                ),
                routing_key=data.get("routing_key", existing_cfg.get("routing_key")),
                recipients=data.get("recipients", existing_cfg.get("recipients")),
            )
        except (InvalidChannelConfig, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
            ) from exc

        channel.config_encrypted = encrypt_secret(json.dumps(new_cfg))
        channel.target_hint = redact_channel_target(channel.channel_type, new_cfg)
        channel.last_error = None

    add_audit_log(
        db,
        org_id=current.org_id,
        action="alert.channel_updated",
        resource_type="notification_channel",
        resource_id=channel.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"updated_fields": sorted(data.keys())},
    )
    await db.commit()
    await db.refresh(channel)
    return channel


@router.post(
    "/{channel_id}/test",
    response_model=Message,
    summary="Send a test alert to a notification channel",
)
async def test_channel(
    channel_id: uuid.UUID,
    request: Request,
    current: AdminDep,
    db: DbDep,
) -> Message:
    channel = await _get_channel_or_404(channel_id, current.org_id, db)
    org = await db.scalar(select(Organisation).where(Organisation.id == current.org_id))
    org_name = org.name if org else "SurfaceWatch"

    try:
        config = (
            json.loads(decrypt_secret(channel.config_encrypted))
            if channel.config_encrypted
            else {}
        )
    except (DecryptionError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Stored channel configuration could not be decrypted",
        ) from exc

    sample_findings = [
        {
            "finding_id": "00000000-0000-0000-0000-000000000000",
            "title": "SurfaceWatch test connectivity check",
            "hostname": org.domain if org else "example.com",
            "cve_id": "TEST-ALERT",
            "cvss_score": None,
            "severity": channel.min_severity.value,
        }
    ]
    delivered, err = await run_in_threadpool(
        deliver_channel,
        channel.channel_type,
        config,
        org_name=org_name,
        findings=sample_findings,
        scan_id="test-delivery",
    )

    now = datetime.now(timezone.utc)
    if delivered:
        channel.last_delivered_at = now
        channel.last_error = None
    else:
        channel.last_error = err or "Test delivery failed"

    add_audit_log(
        db,
        org_id=current.org_id,
        action="alert.channel_tested",
        resource_type="notification_channel",
        resource_id=channel.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"delivered": delivered},
    )
    await db.commit()

    if not delivered:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=err or "Test notification delivery failed",
        )
    return Message(detail=f"Test alert delivered to {channel.name}.")


@router.delete(
    "/{channel_id}",
    response_model=Message,
    summary="Delete a notification channel",
)
async def delete_channel(
    channel_id: uuid.UUID,
    request: Request,
    current: AdminDep,
    db: DbDep,
) -> Message:
    channel = await _get_channel_or_404(channel_id, current.org_id, db)
    name = channel.name
    add_audit_log(
        db,
        org_id=current.org_id,
        action="alert.channel_deleted",
        resource_type="notification_channel",
        resource_id=channel.id,
        actor_user_id=current.id,
        actor_email=current.email,
        actor_type=current.auth_method,
        request=request,
        details={"name": name, "channel_type": channel.channel_type.value},
    )
    await db.delete(channel)
    await db.commit()
    return Message(detail=f"Deleted alert channel '{name}'.")
