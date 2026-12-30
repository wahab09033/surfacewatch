"""OIDC Single Sign-On schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from models.base import UserRole


def _validate_issuer(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("Issuer URL must be an https:// origin")
    return cleaned


class SsoProviderConfigIn(BaseModel):
    provider_name: str = Field(min_length=2, max_length=120)
    issuer_url: str = Field(min_length=8, max_length=512)
    client_id: str = Field(min_length=2, max_length=255)
    client_secret: str | None = Field(default=None, max_length=1024)
    scopes: str = Field(default="openid email profile", max_length=255)
    allowed_domains: list[str] = Field(default_factory=list)
    auto_provision: bool = True
    default_role: UserRole = UserRole.ANALYST
    is_enabled: bool = True

    @field_validator("issuer_url")
    @classmethod
    def _check_issuer(cls, v: str) -> str:
        return _validate_issuer(v)

    @field_validator("default_role")
    @classmethod
    def _no_owner_default(cls, v: UserRole) -> UserRole:
        if v == UserRole.OWNER:
            raise ValueError("SSO auto-provisioned role cannot be owner")
        return v

    @field_validator("allowed_domains")
    @classmethod
    def _normalise_domains(cls, v: list[str]) -> list[str]:
        return sorted({d.strip().lower() for d in v if d and d.strip()})


class SsoProviderOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    org_id: uuid.UUID
    provider_name: str
    issuer_url: str
    client_id: str
    client_secret_configured: bool = False
    scopes: str
    allowed_domains: list[str]
    auto_provision: bool
    default_role: UserRole
    is_enabled: bool
    created_at: datetime
    updated_at: datetime


class SsoAuthorizeRequest(BaseModel):
    email_or_domain: str = Field(min_length=3, max_length=320)
    redirect_uri: str | None = Field(default=None, max_length=512)


class SsoAuthorizeOut(BaseModel):
    authorization_url: str
    state: str
    provider_name: str


class SsoCallbackRequest(BaseModel):
    code: str = Field(min_length=1, max_length=4096)
    state: str = Field(min_length=8, max_length=512)
    redirect_uri: str | None = Field(default=None, max_length=512)
