"""Multi-channel finding alerts (Slack, Microsoft Teams, Discord, Email, PagerDuty, Webhook).

Credentials (webhook URLs, signing secrets, PagerDuty routing keys, email recipient
lists) are per-organisation, validated strictly against SSRF vectors before storage
and again before outbound delivery, encrypted at rest, and never returned in full.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlparse

import httpx
from celery import shared_task
from sqlalchemy import select

from config import settings
from core.crypto import DecryptionError, decrypt_secret
from core.scoring import is_private_address
from db.database import session_scope
from models import NotificationChannel, NotificationChannelType, Organisation
from services import mailer
from workers.safe_http import safe_client

logger = logging.getLogger(__name__)

_SLACK_HOST = "hooks.slack.com"
_DISCORD_HOSTS = frozenset(
    {"discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com"}
)
_TEAMS_ALLOWED_SUFFIXES = (
    ".webhook.office.com",
    ".office.com",
    ".logic.azure.com",
    ".powerplatform.com",
)
_PAGERDUTY_EVENTS_URL = "https://events.pagerduty.com/v2/enqueue"
_PAGERDUTY_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")

_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

_SEVERITY_COLOUR = {
    "critical": "#c1443c",
    "high": "#c4703a",
    "medium": "#b08a2e",
    "low": "#3f7f6b",
    "info": "#6b6b78",
}

_DISCORD_COLOUR = {
    "critical": 0xC1443C,
    "high": 0xC4703A,
    "medium": 0xB08A2E,
    "low": 0x3F7F6B,
    "info": 0x6B6B78,
}


class InvalidChannelConfig(ValueError):
    """Raised when a notification channel's target or credential is invalid."""


class InvalidWebhookURL(InvalidChannelConfig):
    """Raised when a URL is not a usable incoming webhook."""


def _basic_https_check(url: str) -> tuple[str, Any]:
    candidate = (url or "").strip()
    if not candidate:
        raise InvalidWebhookURL("Webhook URL is empty")
    if len(candidate) > 512:
        raise InvalidWebhookURL("Webhook URL is too long")

    parsed = urlparse(candidate)
    if parsed.scheme != "https":
        raise InvalidWebhookURL("Webhook URL must use https")
    if not parsed.hostname:
        raise InvalidWebhookURL("Webhook URL must include a hostname")
    if parsed.username or parsed.password:
        raise InvalidWebhookURL("Webhook URL must not embed credentials")
    if is_private_address(parsed.hostname):
        raise InvalidWebhookURL("Webhook URL must not point to a private or internal address")
    return candidate, parsed


def validate_webhook_url(url: str) -> str:
    """Return the normalised Slack incoming-webhook URL, or raise ``InvalidWebhookURL``."""
    candidate, parsed = _basic_https_check(url)
    if parsed.hostname != _SLACK_HOST:
        raise InvalidWebhookURL(f"Webhook URL must be on {_SLACK_HOST}")
    if not parsed.path.startswith("/services/"):
        raise InvalidWebhookURL("Not an incoming-webhook URL (expected /services/...)")
    return candidate


def validate_teams_webhook_url(url: str) -> str:
    """Validate a Microsoft Teams / Power Automate workflow webhook URL."""
    candidate, parsed = _basic_https_check(url)
    host = (parsed.hostname or "").lower()
    if not any(host.endswith(suffix) for suffix in _TEAMS_ALLOWED_SUFFIXES):
        raise InvalidWebhookURL(
            "Teams webhook must be on an official Microsoft Teams, Office, "
            "Power Platform, or Azure Logic Apps HTTPS host"
        )
    return candidate


def validate_discord_webhook_url(url: str) -> str:
    """Validate a Discord incoming webhook URL."""
    candidate, parsed = _basic_https_check(url)
    host = (parsed.hostname or "").lower()
    if host not in _DISCORD_HOSTS:
        raise InvalidWebhookURL("Discord webhook must be on discord.com or discordapp.com")
    if not parsed.path.startswith("/api/webhooks/"):
        raise InvalidWebhookURL("Discord webhook path must start with /api/webhooks/")
    return candidate


def validate_generic_webhook_url(url: str) -> str:
    """Validate a generic external HTTPS webhook endpoint."""
    candidate, _ = _basic_https_check(url)
    return candidate


def validate_pagerduty_routing_key(routing_key: str) -> str:
    key = (routing_key or "").strip()
    if not _PAGERDUTY_KEY_RE.match(key):
        raise InvalidChannelConfig(
            "PagerDuty routing key must be 16–128 alphanumeric, dash, or underscore characters"
        )
    return key


def redact(url: str | None) -> str | None:
    """A hint that identifies a Slack webhook without exposing the secret segment."""
    if not url:
        return None
    parts = urlparse(url).path.strip("/").split("/")
    if len(parts) >= 3 and parts[0] == "services":
        return f"hooks.slack.com/services/{parts[1]}/{parts[2]}/{'•' * 8}"
    return "hooks.slack.com/services/…"


def _redact_url_generic(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlparse(url)
    host = parsed.hostname or "webhook"
    parts = [p for p in parsed.path.split("/") if p]
    if not parts:
        return f"{host}/{'•' * 8}"
    return f"{host}/{parts[0]}/{'•' * 8}"


def redact_channel_target(
    channel_type: NotificationChannelType | str, config: dict[str, Any]
) -> str | None:
    ctype = (
        channel_type.value
        if isinstance(channel_type, NotificationChannelType)
        else str(channel_type)
    )
    if ctype == NotificationChannelType.SLACK.value:
        return redact(config.get("webhook_url"))
    if ctype == NotificationChannelType.DISCORD.value:
        url = config.get("webhook_url") or ""
        parts = [p for p in urlparse(url).path.split("/") if p]
        if len(parts) >= 3:
            return f"discord.com/api/webhooks/{parts[2]}/{'•' * 8}"
        return "discord.com/api/webhooks/…"
    if ctype in (
        NotificationChannelType.TEAMS.value,
        NotificationChannelType.WEBHOOK.value,
    ):
        return _redact_url_generic(config.get("webhook_url"))
    if ctype == NotificationChannelType.PAGERDUTY.value:
        key = str(config.get("routing_key") or "")
        tail = key[-4:] if len(key) >= 4 else "••••"
        return f"pd:{'•' * 8}{tail}"
    if ctype == NotificationChannelType.EMAIL.value:
        recipients = config.get("recipients") or []
        if not recipients:
            return None
        first = str(recipients[0])
        local, _, domain = first.partition("@")
        masked = f"{local[:2]}{'•' * 4}@{domain}" if domain else first
        if len(recipients) > 1:
            return f"{masked} (+{len(recipients) - 1})"
        return masked
    return None


def _meets_threshold(severity: str, min_severity: str | None = None) -> bool:
    threshold = min_severity or settings.slack_min_severity
    try:
        return _SEVERITY_ORDER.index(severity.lower()) >= _SEVERITY_ORDER.index(
            threshold.lower()
        )
    except ValueError:
        return False


def _top_severity(findings: list[dict[str, Any]]) -> str:
    best = "info"
    best_idx = 0
    for item in findings:
        sev = str(item.get("severity", "info")).lower()
        if sev in _SEVERITY_ORDER:
            idx = _SEVERITY_ORDER.index(sev)
            if idx >= best_idx:
                best_idx = idx
                best = sev
    return best


def build_blocks(
    *, findings: list[dict[str, Any]], org_name: str, scan_id: str | None
) -> dict[str, Any]:
    """Compose the Slack Block Kit payload."""
    count = len(findings)
    top_sev = _top_severity(findings)
    heading = (
        f"{count} new {top_sev if count == 1 else 'security'} finding"
        f"{'s' if count != 1 else ''} — {org_name}"
        if top_sev != "critical"
        else f"{count} new critical finding{'s' if count != 1 else ''} — {org_name}"
    )

    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": "🔴 " + heading, "emoji": True},
        }
    ]

    shown = findings[:10]
    for finding in shown:
        cvss = finding.get("cvss_score")
        fields = [
            {"type": "mrkdwn", "text": f"*Asset*\n`{finding.get('hostname', 'unknown')}`"},
            {"type": "mrkdwn", "text": f"*CVE*\n`{finding.get('cve_id', 'n/a')}`"},
            {
                "type": "mrkdwn",
                "text": f"*CVSS*\n{cvss if cvss is not None else 'not scored'}",
            },
            {
                "type": "mrkdwn",
                "text": f"*Severity*\n{str(finding.get('severity', 'critical')).upper()}",
            },
        ]
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*{finding.get('title', 'Untitled')}*"},
                "fields": fields,
            }
        )
        blocks.append({"type": "divider"})

    if count > len(shown):
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"_…and {count - len(shown)} more. "
                        f"Open SurfaceWatch to see the full list._",
                    }
                ],
            }
        )

    if scan_id:
        blocks.append(
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": f"Scan `{scan_id}`"}],
            }
        )

    return {
        "text": heading,
        "blocks": blocks,
        "attachments": [
            {
                "color": _SEVERITY_COLOUR.get(top_sev, _SEVERITY_COLOUR["critical"]),
                "blocks": [],
            }
        ],
    }


def build_teams_payload(
    *, findings: list[dict[str, Any]], org_name: str, scan_id: str | None
) -> dict[str, Any]:
    """Compose an Adaptive Card payload compatible with Microsoft Teams webhooks."""
    count = len(findings)
    top_sev = _top_severity(findings)
    shown = findings[:10]
    facts = [
        {
            "title": f"[{str(f.get('severity', 'high')).upper()}] {f.get('hostname', 'unknown')}",
            "value": (
                f"{f.get('title', 'Untitled')} "
                f"({f.get('cve_id') or 'n/a'}, CVSS {f.get('cvss_score') or 'n/a'})"
            ),
        }
        for f in shown
    ]
    if count > len(shown):
        facts.append({"title": "Summary", "value": f"…and {count - len(shown)} more findings."})
    if scan_id:
        facts.append({"title": "Scan", "value": str(scan_id)})

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "text": f"SurfaceWatch Alert — {org_name} ({count} {top_sev}+)",
                        },
                        {"type": "FactSet", "facts": facts},
                    ],
                },
            }
        ],
    }


def build_discord_payload(
    *, findings: list[dict[str, Any]], org_name: str, scan_id: str | None
) -> dict[str, Any]:
    """Compose a Discord webhook embed payload."""
    count = len(findings)
    top_sev = _top_severity(findings)
    shown = findings[:10]
    fields = [
        {
            "name": f"[{str(f.get('severity', 'critical')).upper()}] {f.get('hostname', 'unknown')}",
            "value": (
                f"{f.get('title', 'Untitled')}\n"
                f"CVE: `{f.get('cve_id') or 'n/a'}` | CVSS: `{f.get('cvss_score') or 'n/a'}`"
            )[:1024],
            "inline": False,
        }
        for f in shown
    ]
    footer_text = f"Scan {scan_id}" if scan_id else "SurfaceWatch Security Alert"
    if count > len(shown):
        footer_text += f" (+{count - len(shown)} more)"
    return {
        "content": f"**SurfaceWatch — {org_name}**: {count} new finding(s)",
        "embeds": [
            {
                "title": f"{count} New Security Finding{'s' if count != 1 else ''}",
                "color": _DISCORD_COLOUR.get(top_sev, _DISCORD_COLOUR["critical"]),
                "fields": fields,
                "footer": {"text": footer_text},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        ],
    }


def build_pagerduty_payload(
    *, routing_key: str, findings: list[dict[str, Any]], org_name: str, scan_id: str | None
) -> dict[str, Any]:
    """Compose a PagerDuty Events v2 trigger payload."""
    count = len(findings)
    top_sev = _top_severity(findings)
    pd_severity = (
        top_sev if top_sev in ("critical", "warning", "info", "error") else "warning"
    )
    if top_sev == "high":
        pd_severity = "error"
    elif top_sev == "medium":
        pd_severity = "warning"

    dedup = f"surfacewatch:{org_name}:{scan_id}" if scan_id else f"surfacewatch:{org_name}:{uuid.uuid4()}"
    return {
        "routing_key": routing_key,
        "event_action": "trigger",
        "dedup_key": dedup[:255],
        "payload": {
            "summary": f"SurfaceWatch ({org_name}): {count} new {top_sev} finding(s)",
            "source": "SurfaceWatch ASM",
            "severity": pd_severity,
            "component": str(findings[0].get("hostname", org_name)) if findings else org_name,
            "custom_details": {
                "organisation": org_name,
                "scan_id": scan_id,
                "count": count,
                "findings": [
                    {
                        "title": f.get("title"),
                        "hostname": f.get("hostname"),
                        "cve_id": f.get("cve_id"),
                        "cvss_score": f.get("cvss_score"),
                        "severity": f.get("severity"),
                    }
                    for f in findings[:15]
                ],
            },
        },
    }


def build_generic_webhook_payload(
    *, findings: list[dict[str, Any]], org_name: str, scan_id: str | None
) -> dict[str, Any]:
    return {
        "event": "findings.alert",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "organisation": org_name,
        "scan_id": scan_id,
        "count": len(findings),
        "findings": [
            {
                "finding_id": f.get("finding_id"),
                "title": f.get("title"),
                "hostname": f.get("hostname"),
                "cve_id": f.get("cve_id"),
                "cvss_score": f.get("cvss_score"),
                "severity": f.get("severity"),
            }
            for f in findings[:50]
        ],
    }


def _sign_webhook_body(body_bytes: bytes, signing_secret: str) -> str:
    digest = hmac.new(signing_secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _post_with_validator(
    url: str,
    payload: dict[str, Any],
    *,
    validator: Callable[[str], str],
    signing_secret: str | None = None,
    extra_headers: dict[str, str] | None = None,
    client: httpx.Client | None = None,
    label: str = "Webhook",
) -> tuple[bool, str | None]:
    try:
        validator(url)
    except InvalidChannelConfig as exc:
        logger.warning("Refusing to call stored %s target: %s", label, exc)
        return False, str(exc)

    headers = {"Content-Type": "application/json", **(extra_headers or {})}
    raw_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if signing_secret:
        headers["X-SurfaceWatch-Signature"] = _sign_webhook_body(raw_bytes, signing_secret)

    owns = client is None
    client = client or safe_client(timeout=settings.slack_timeout_seconds)
    try:
        response = client.post(url, content=raw_bytes, headers=headers)
    except httpx.HTTPError as exc:
        logger.warning("%s webhook request failed: %s", label, type(exc).__name__)
        return False, type(exc).__name__
    finally:
        if owns:
            client.close()

    if response.status_code == 404:
        return False, f"{label} endpoint returned HTTP 404"
    if response.status_code >= 400:
        msg = f"{label} returned HTTP {response.status_code}"
        logger.warning("%s: %s", msg, response.text[:200])
        return False, msg
    return True, None


def post(url: str, payload: dict[str, Any], *, client: httpx.Client | None = None) -> bool:
    """POST to Slack. Returns True on success; never raises, never logs the URL."""
    try:
        validate_webhook_url(url)
    except InvalidWebhookURL as exc:
        logger.warning("Refusing to call stored webhook: %s", exc)
        return False

    owns = client is None
    client = client or safe_client(timeout=settings.slack_timeout_seconds)
    try:
        response = client.post(url, json=payload)
    except httpx.HTTPError as exc:
        logger.warning("Slack webhook request failed: %s", type(exc).__name__)
        return False
    finally:
        if owns:
            client.close()

    if response.status_code == 404:
        logger.warning("Slack webhook returned 404 — it was probably revoked in Slack")
        return False
    if response.status_code >= 400:
        logger.warning(
            "Slack webhook returned HTTP %s: %s",
            response.status_code,
            response.text[:200],
        )
        return False
    return True


def deliver_channel(
    channel_type: NotificationChannelType,
    config: dict[str, Any],
    *,
    org_name: str,
    findings: list[dict[str, Any]],
    scan_id: str | None = None,
    client: httpx.Client | None = None,
) -> tuple[bool, str | None]:
    """Deliver findings to a single configured notification channel."""
    if channel_type == NotificationChannelType.SLACK:
        url = str(config.get("webhook_url") or "")
        payload = build_blocks(findings=findings, org_name=org_name, scan_id=scan_id)
        ok = post(url, payload, client=client)
        return ok, None if ok else "Slack webhook delivery failed"

    if channel_type == NotificationChannelType.TEAMS:
        url = str(config.get("webhook_url") or "")
        payload = build_teams_payload(findings=findings, org_name=org_name, scan_id=scan_id)
        return _post_with_validator(
            url, payload, validator=validate_teams_webhook_url, client=client, label="Teams"
        )

    if channel_type == NotificationChannelType.DISCORD:
        url = str(config.get("webhook_url") or "")
        payload = build_discord_payload(findings=findings, org_name=org_name, scan_id=scan_id)
        return _post_with_validator(
            url, payload, validator=validate_discord_webhook_url, client=client, label="Discord"
        )

    if channel_type == NotificationChannelType.WEBHOOK:
        url = str(config.get("webhook_url") or "")
        secret = config.get("signing_secret") or None
        payload = build_generic_webhook_payload(
            findings=findings, org_name=org_name, scan_id=scan_id
        )
        return _post_with_validator(
            url,
            payload,
            validator=validate_generic_webhook_url,
            signing_secret=secret,
            extra_headers={"X-SurfaceWatch-Event": "findings.alert"},
            client=client,
            label="Webhook",
        )

    if channel_type == NotificationChannelType.PAGERDUTY:
        try:
            routing_key = validate_pagerduty_routing_key(str(config.get("routing_key") or ""))
        except InvalidChannelConfig as exc:
            return False, str(exc)
        payload = build_pagerduty_payload(
            routing_key=routing_key, findings=findings, org_name=org_name, scan_id=scan_id
        )
        return _post_with_validator(
            _PAGERDUTY_EVENTS_URL,
            payload,
            validator=lambda u: u,
            client=client,
            label="PagerDuty",
        )

    if channel_type == NotificationChannelType.EMAIL:
        recipients = [str(r).strip() for r in (config.get("recipients") or []) if str(r).strip()]
        if not recipients:
            return False, "No email recipients configured"
        if not mailer.is_configured():
            return False, "SMTP_HOST is not configured"
        ok = mailer.send_findings_alert_email(
            to=recipients, org_name=org_name, findings=findings, scan_id=scan_id
        )
        return ok, None if ok else "SMTP email delivery failed"

    return False, f"Unsupported channel type: {channel_type}"


@shared_task(
    name="workers.notifier.notify_critical",
    bind=True,
    max_retries=3,
    default_retry_delay=30,
    soft_time_limit=120,
)
def notify_critical(
    self,
    org_id: str,
    findings: list[dict[str, Any]],
    scan_id: str | None = None,
) -> dict[str, Any]:
    """Alert an organisation's configured channels about newly created findings."""
    if not settings.notifications_enabled:
        return {"sent": False, "reason": "disabled"}

    with session_scope() as session:
        org = session.get(Organisation, uuid.UUID(str(org_id)))
        if org is None:
            return {"sent": False, "reason": "org_missing"}
        legacy_webhook = org.slack_webhook_url
        org_name = org.name

        channel_rows = list(
            session.scalars(
                select(NotificationChannel).where(
                    NotificationChannel.org_id == org.id,
                    NotificationChannel.is_enabled.is_(True),
                )
            )
        )
        channels = [
            {
                "id": row.id,
                "name": row.name,
                "type": row.channel_type,
                "min_severity": row.min_severity.value,
                "config_encrypted": row.config_encrypted,
            }
            for row in channel_rows
        ]

    # Preserve exact return/reason semantics when no custom NotificationChannel
    # rows exist (legacy Slack-only configuration).
    if not channels:
        if not settings.slack_notifications_enabled:
            return {"sent": False, "reason": "disabled"}
        eligible = [
            f
            for f in findings
            if _meets_threshold(str(f.get("severity", "")).lower(), settings.slack_min_severity)
        ]
        if not eligible:
            return {"sent": False, "reason": "below_threshold"}
        if not legacy_webhook:
            return {"sent": False, "reason": "not_configured"}

        payload = build_blocks(findings=eligible, org_name=org_name, scan_id=scan_id)
        sent = post(legacy_webhook, payload)
        if not sent:
            try:
                raise self.retry(exc=RuntimeError("Slack webhook delivery failed"))
            except self.MaxRetriesExceededError:
                logger.error(
                    "Giving up on Slack notification for org %s after %s attempts",
                    org_id,
                    self.max_retries,
                )
                return {"sent": False, "reason": "delivery_failed"}
        logger.info("Slack alert delivered for org %s (%s finding(s))", org_id, len(eligible))
        return {"sent": True, "count": len(eligible)}

    # Multi-channel fan-out (optional legacy Slack + all matching NotificationChannels)
    results: list[dict[str, Any]] = []
    any_eligible = False
    any_sent = False
    max_count = 0

    if legacy_webhook and settings.slack_notifications_enabled:
        legacy_eligible = [
            f
            for f in findings
            if _meets_threshold(str(f.get("severity", "")).lower(), settings.slack_min_severity)
        ]
        if legacy_eligible:
            any_eligible = True
            payload = build_blocks(findings=legacy_eligible, org_name=org_name, scan_id=scan_id)
            ok = post(legacy_webhook, payload)
            any_sent = any_sent or ok
            if ok:
                max_count = max(max_count, len(legacy_eligible))
            results.append({"channel": "legacy_slack", "sent": ok, "count": len(legacy_eligible)})

    now = datetime.now(timezone.utc)
    updates: dict[uuid.UUID, tuple[datetime | None, str | None]] = {}

    for ch in channels:
        eligible_ch = [
            f
            for f in findings
            if _meets_threshold(str(f.get("severity", "")).lower(), ch["min_severity"])
        ]
        if not eligible_ch:
            continue
        any_eligible = True
        try:
            config = (
                json.loads(decrypt_secret(ch["config_encrypted"]))
                if ch["config_encrypted"]
                else {}
            )
        except (DecryptionError, ValueError) as exc:
            updates[ch["id"]] = (None, str(exc))
            results.append({"channel": ch["name"], "sent": False, "error": str(exc)})
            continue

        ok, err = deliver_channel(
            ch["type"], config, org_name=org_name, findings=eligible_ch, scan_id=scan_id
        )
        if ok:
            any_sent = True
            max_count = max(max_count, len(eligible_ch))
            updates[ch["id"]] = (now, None)
        else:
            updates[ch["id"]] = (None, err or "Delivery failed")
        results.append(
            {"channel": ch["name"], "type": ch["type"].value, "sent": ok, "error": err}
        )

    if updates:
        with session_scope() as session:
            for ch_id, (delivered_at, err) in updates.items():
                row = session.get(NotificationChannel, ch_id)
                if row is not None:
                    if delivered_at is not None:
                        row.last_delivered_at = delivered_at
                    row.last_error = err

    if not any_eligible:
        return {"sent": False, "reason": "below_threshold"}
    if not any_sent:
        return {"sent": False, "reason": "delivery_failed", "channels": results}
    return {"sent": True, "count": max_count, "channels": results}


__all__ = [
    "InvalidChannelConfig",
    "InvalidWebhookURL",
    "build_blocks",
    "build_discord_payload",
    "build_generic_webhook_payload",
    "build_pagerduty_payload",
    "build_teams_payload",
    "deliver_channel",
    "notify_critical",
    "post",
    "redact",
    "redact_channel_target",
    "validate_discord_webhook_url",
    "validate_generic_webhook_url",
    "validate_pagerduty_routing_key",
    "validate_teams_webhook_url",
    "validate_webhook_url",
]
