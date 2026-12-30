"""Jira Cloud integration schemas."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

_PROJECT_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,31}$")


class JiraConfigIn(BaseModel):
    base_url: str = Field(min_length=10, max_length=512)
    user_email: EmailStr
    api_token: str | None = Field(default=None, max_length=1024)
    project_key: str = Field(min_length=1, max_length=32)
    issue_type: str = Field(default="Bug", min_length=1, max_length=64)
    is_enabled: bool = True

    @field_validator("base_url")
    @classmethod
    def _check_base_url(cls, v: str) -> str:
        cleaned = v.strip().rstrip("/")
        parsed = urlparse(cleaned)
        if parsed.scheme != "https" or not parsed.netloc:
            raise ValueError("Jira base_url must use https://")
        return cleaned

    @field_validator("project_key")
    @classmethod
    def _check_project_key(cls, v: str) -> str:
        key = v.strip().upper()
        if not _PROJECT_KEY_RE.match(key):
            raise ValueError("Project key must match ^[A-Z][A-Z0-9_]*$")
        return key


class JiraConfigOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    org_id: uuid.UUID
    base_url: str
    user_email: str
    api_token_configured: bool = True
    project_key: str
    issue_type: str
    is_enabled: bool
    created_at: datetime
    updated_at: datetime
