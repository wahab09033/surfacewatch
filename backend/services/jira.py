"""Jira Cloud REST API v3 client for exporting security findings."""

from __future__ import annotations

import base64
from typing import Any

import httpx

from config import settings
from models import Finding
from workers.safe_http import UnsafeAddressError, safe_async_client


class JiraError(RuntimeError):
    """Raised when Jira Cloud refuses or fails a request."""


def _basic_auth_header(email: str, api_token: str) -> str:
    raw = f"{email}:{api_token}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


async def test_jira_connection(*, base_url: str, user_email: str, api_token: str) -> str:
    """Call /rest/api/3/myself to verify credentials cleanly."""
    url = f"{base_url.rstrip('/')}/rest/api/3/myself"
    try:
        async with safe_async_client(
            timeout=httpx.Timeout(10.0),
            follow_redirects=False,
            headers={
                "Authorization": _basic_auth_header(user_email, api_token),
                "Accept": "application/json",
                "User-Agent": settings.http_user_agent,
            },
        ) as client:
            resp = await client.get(url)
    except (UnsafeAddressError, httpx.HTTPError) as exc:
        raise JiraError(f"Could not connect to Jira: {exc}") from exc

    if resp.status_code != 200:
        raise JiraError(f"Jira authentication failed (HTTP {resp.status_code})")

    data = resp.json()
    return str(data.get("displayName") or user_email)


def _adf_paragraph(text: str) -> dict[str, Any]:
    return {
        "type": "paragraph",
        "content": [{"type": "text", "text": text}],
    }


def _build_issue_payload(
    *,
    project_key: str,
    issue_type: str,
    finding: Finding,
    hostname: str | None,
) -> dict[str, Any]:
    summary_host = f" ({hostname})" if hostname else ""
    summary = f"[{finding.severity.value.upper()}] {finding.title}{summary_host}"[:250]

    blocks: list[dict[str, Any]] = [
        _adf_paragraph(
            f"Severity: {finding.severity.value.upper()}"
            + (f" | CVE: {finding.cve_id}" if finding.cve_id else "")
            + (f" | CVSS: {finding.cvss_score:.1f}" if finding.cvss_score is not None else "")
        )
    ]
    if hostname:
        blocks.append(_adf_paragraph(f"Affected Asset: {hostname}"))
    if finding.description:
        blocks.append(_adf_paragraph(f"Description: {finding.description[:3000]}"))
    if finding.remediation:
        blocks.append(_adf_paragraph(f"Remediation: {finding.remediation[:3000]}"))

    console_url = f"{settings.app_public_url.rstrip('/')}/findings"
    blocks.append(_adf_paragraph(f"SurfaceWatch Console: {console_url}"))

    return {
        "fields": {
            "project": {"key": project_key},
            "summary": summary,
            "issuetype": {"name": issue_type},
            "description": {"type": "doc", "version": 1, "content": blocks},
            "labels": ["surfacewatch", f"severity-{finding.severity.value}"],
        }
    }


async def create_jira_issue(
    *,
    base_url: str,
    user_email: str,
    api_token: str,
    project_key: str,
    issue_type: str,
    finding: Finding,
    hostname: str | None,
) -> tuple[str, str]:
    """Create a Jira Cloud issue and return (issue_key, browse_url)."""
    root = base_url.rstrip("/")
    url = f"{root}/rest/api/3/issue"
    payload = _build_issue_payload(
        project_key=project_key,
        issue_type=issue_type,
        finding=finding,
        hostname=hostname,
    )

    try:
        async with safe_async_client(
            timeout=httpx.Timeout(12.0),
            follow_redirects=False,
            headers={
                "Authorization": _basic_auth_header(user_email, api_token),
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": settings.http_user_agent,
            },
        ) as client:
            resp = await client.post(url, json=payload)
    except (UnsafeAddressError, httpx.HTTPError) as exc:
        raise JiraError(f"Failed creating Jira issue: {exc}") from exc

    if resp.status_code not in (200, 201):
        raise JiraError(f"Jira returned HTTP {resp.status_code}: {resp.text[:250]}")

    data = resp.json()
    key = data.get("key")
    if not isinstance(key, str) or not key:
        raise JiraError("Jira response did not include an issue key")
    return key, f"{root}/browse/{key}"
