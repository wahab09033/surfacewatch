"""Generic SMTP email transport and transactional email templates.

Works with Gmail, Amazon SES, Resend SMTP, Postmark, Mailgun, or an internal
relay. Configured purely via ``SMTP_*`` environment variables.

When ``SMTP_HOST`` is blank, ``send_email`` logs a warning and returns ``False``
without raising, so local development and air-gapped deployments continue to
work cleanly.
"""

from __future__ import annotations

import html
import logging
import smtplib
from email.message import EmailMessage
from email.utils import formataddr
from typing import Iterable

from config import settings

logger = logging.getLogger(__name__)


class MailerError(RuntimeError):
    """Raised when sending email fails and the caller requested strict delivery."""


def is_configured() -> bool:
    return bool(settings.smtp_host.strip())


def build_message(
    *,
    to: str | Iterable[str],
    subject: str,
    text_body: str,
    html_body: str | None = None,
) -> EmailMessage:
    recipients = [to] if isinstance(to, str) else [addr.strip() for addr in to if addr.strip()]
    if not recipients:
        raise ValueError("At least one recipient email address is required")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((settings.smtp_from_name, settings.smtp_from_email))
    msg["To"] = ", ".join(recipients)
    msg.set_content(text_body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    return msg


def deliver_smtp(message: EmailMessage) -> None:
    """Open an SMTP connection and transmit ``message``."""
    host = settings.smtp_host.strip()
    port = settings.smtp_port
    timeout = settings.smtp_timeout_seconds

    if settings.smtp_use_ssl:
        with smtplib.SMTP_SSL(host, port, timeout=timeout) as server:
            if settings.smtp_username:
                server.login(settings.smtp_username, settings.smtp_password)
            server.send_message(message)
        return

    with smtplib.SMTP(host, port, timeout=timeout) as server:
        if settings.smtp_use_tls:
            server.starttls()
        if settings.smtp_username:
            server.login(settings.smtp_username, settings.smtp_password)
        server.send_message(message)


def send_email(
    *,
    to: str | Iterable[str],
    subject: str,
    text_body: str,
    html_body: str | None = None,
) -> bool:
    """Send an email via configured SMTP. Returns True if sent, False otherwise."""
    if not is_configured():
        logger.info("SMTP_HOST unset; skipping email %r", subject)
        return False

    try:
        message = build_message(
            to=to, subject=subject, text_body=text_body, html_body=html_body
        )
        deliver_smtp(message)
        return True
    except Exception as exc:
        logger.warning("SMTP delivery failed for %r: %s", subject, type(exc).__name__)
        return False


def send_password_reset_email(*, to: str, reset_url: str, ttl_minutes: int) -> bool:
    safe_url = html.escape(reset_url, quote=True)
    text_body = (
        "Reset your SurfaceWatch password\n\n"
        f"Open this link within {ttl_minutes} minutes to choose a new password:\n"
        f"{reset_url}\n\n"
        "If you did not request this, you can safely ignore this email."
    )
    html_body = (
        "<p><strong>Reset your SurfaceWatch password</strong></p>"
        f"<p>Open the link below within {ttl_minutes} minutes to choose a new password:</p>"
        f'<p><a href="{safe_url}">{safe_url}</a></p>'
        "<p>If you did not request this reset, you can safely ignore this message.</p>"
    )
    return send_email(
        to=to,
        subject="SurfaceWatch password reset",
        text_body=text_body,
        html_body=html_body,
    )


def send_invitation_email(
    *,
    to: str,
    org_name: str,
    inviter_email: str,
    role: str,
    accept_url: str,
    expire_days: int,
) -> bool:
    safe_org = html.escape(org_name)
    safe_inviter = html.escape(inviter_email)
    safe_role = html.escape(role)
    safe_url = html.escape(accept_url, quote=True)
    text_body = (
        f"You have been invited to {org_name} on SurfaceWatch\n\n"
        f"{inviter_email} invited you with the {role} role.\n"
        f"Accept this invitation within {expire_days} days:\n"
        f"{accept_url}\n"
    )
    html_body = (
        f"<p>You have been invited to <strong>{safe_org}</strong> on SurfaceWatch.</p>"
        f"<p>{safe_inviter} assigned you the <strong>{safe_role}</strong> role.</p>"
        f'<p><a href="{safe_url}">Accept invitation</a> '
        f"(expires in {expire_days} days).</p>"
    )
    return send_email(
        to=to,
        subject=f"Invitation to {org_name} on SurfaceWatch",
        text_body=text_body,
        html_body=html_body,
    )


def send_findings_alert_email(
    *,
    to: Iterable[str],
    org_name: str,
    findings: list[dict],
    scan_id: str | None = None,
) -> bool:
    """Deliver a concise summary of new security findings to email recipients."""
    count = len(findings)
    subject = f"[SurfaceWatch] {count} new finding{'s' if count != 1 else ''} — {org_name}"
    shown = findings[:15]
    lines = [
        f"SurfaceWatch detected {count} new finding(s) for {org_name}.",
        "",
    ]
    rows_html = []
    for item in shown:
        sev = str(item.get("severity", "unknown")).upper()
        title = str(item.get("title", "Untitled"))
        host = str(item.get("hostname", "unknown"))
        cve = str(item.get("cve_id") or "n/a")
        cvss = item.get("cvss_score")
        cvss_text = str(cvss) if cvss is not None else "n/a"
        lines.append(f"- [{sev}] {title} | Asset: {host} | CVE: {cve} | CVSS: {cvss_text}")
        rows_html.append(
            "<tr>"
            f"<td><strong>{html.escape(sev)}</strong></td>"
            f"<td>{html.escape(title)}</td>"
            f"<td>{html.escape(host)}</td>"
            f"<td>{html.escape(cve)}</td>"
            f"<td>{html.escape(cvss_text)}</td>"
            "</tr>"
        )

    if count > len(shown):
        lines.append(f"...and {count - len(shown)} more in SurfaceWatch.")
    if scan_id:
        lines.append(f"\nScan ID: {scan_id}")

    safe_org = html.escape(org_name)
    html_body = (
        f"<p><strong>SurfaceWatch Alert — {safe_org}</strong></p>"
        f"<p>{count} new finding(s) matched this notification channel's threshold.</p>"
        '<table border="1" cellpadding="6" cellspacing="0" '
        'style="border-collapse:collapse;font-family:sans-serif;font-size:13px;">'
        "<thead><tr><th>Severity</th><th>Finding</th><th>Asset</th>"
        "<th>CVE</th><th>CVSS</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table>"
    )
    if scan_id:
        html_body += f"<p><small>Scan: <code>{html.escape(str(scan_id))}</code></small></p>"

    return send_email(
        to=list(to),
        subject=subject,
        text_body="\n".join(lines),
        html_body=html_body,
    )


__all__ = [
    "MailerError",
    "build_message",
    "deliver_smtp",
    "is_configured",
    "send_email",
    "send_findings_alert_email",
    "send_invitation_email",
    "send_password_reset_email",
]
