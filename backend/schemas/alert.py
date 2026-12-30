"""Multi-channel alert configuration payloads."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator

from models.base import NotificationChannelType, Severity
from workers.notifier import (
    InvalidChannelConfig,
    validate_discord_webhook_url,
    validate_generic_webhook_url,
    validate_pagerduty_routing_key,
    validate_teams_webhook_url,
    validate_webhook_url,
)


def _validate_channel_config(
    channel_type: NotificationChannelType,
    *,
    webhook_url: str | None,
    signing_secret: str | None,
    routing_key: str | None,
    recipients: list[EmailStr] | None,
) -> dict[str, Any]:
    if channel_type == NotificationChannelType.SLACK:
        if not webhook_url:
            raise ValueError("Slack channel requires webhook_url")
        return {"webhook_url": validate_webhook_url(webhook_url)}

    if channel_type == NotificationChannelType.TEAMS:
        if not webhook_url:
            raise ValueError("Microsoft Teams channel requires webhook_url")
        return {"webhook_url": validate_teams_webhook_url(webhook_url)}

    if channel_type == NotificationChannelType.DISCORD:
        if not webhook_url:
            raise ValueError("Discord channel requires webhook_url")
        return {"webhook_url": validate_discord_webhook_url(webhook_url)}

    if channel_type == NotificationChannelType.WEBHOOK:
        if not webhook_url:
            raise ValueError("Webhook channel requires webhook_url")
        cfg: dict[str, Any] = {"webhook_url": validate_generic_webhook_url(webhook_url)}
        if signing_secret and signing_secret.strip():
            cfg["signing_secret"] = signing_secret.strip()
        return cfg

    if channel_type == NotificationChannelType.PAGERDUTY:
        if not routing_key:
            raise ValueError("PagerDuty channel requires routing_key")
        return {"routing_key": validate_pagerduty_routing_key(routing_key)}

    if channel_type == NotificationChannelType.EMAIL:
        clean = [str(r).strip().lower() for r in (recipients or []) if str(r).strip()]
        if not clean:
            raise ValueError("Email channel requires at least one recipient address")
        return {"recipients": clean}

    raise ValueError(f"Unsupported channel_type: {channel_type}")


class NotificationChannelCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    channel_type: NotificationChannelType
    min_severity: Severity = Severity.CRITICAL
    is_enabled: bool = True
    webhook_url: str | None = Field(default=None, max_length=512)
    signing_secret: str | None = Field(default=None, max_length=256)
    routing_key: str | None = Field(default=None, max_length=128)
    recipients: list[EmailStr] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _validate_target(self) -> NotificationChannelCreate:
        try:
            _validate_channel_config(
                self.channel_type,
                webhook_url=self.webhook_url,
                signing_secret=self.signing_secret,
                routing_key=self.routing_key,
                recipients=self.recipients,
            )
        except InvalidChannelConfig as exc:
            raise ValueError(str(exc)) from exc
        return self

    def build_config(self) -> dict[str, Any]:
        return _validate_channel_config(
            self.channel_type,
            webhook_url=self.webhook_url,
            signing_secret=self.signing_secret,
            routing_key=self.routing_key,
            recipients=self.recipients,
        )


class NotificationChannelUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    min_severity: Severity | None = None
    is_enabled: bool | None = None
    webhook_url: str | None = Field(default=None, max_length=512)
    signing_secret: str | None = Field(default=None, max_length=256)
    routing_key: str | None = Field(default=None, max_length=128)
    recipients: list[EmailStr] | None = Field(default=None, max_length=20)


class NotificationChannelOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    org_id: uuid.UUID
    created_by: uuid.UUID | None
    name: str
    channel_type: NotificationChannelType
    target_hint: str | None
    min_severity: Severity
    is_enabled: bool
    last_delivered_at: datetime | None
    last_error: str | None
    created_at: datetime
    updated_at: datetime


__all__ = [
    "NotificationChannelCreate",
    "NotificationChannelOut",
    "NotificationChannelUpdate",
    "_validate_channel_config",
]
