"""Tests for Phase 1 security & workflow capabilities:
- Encrypted secret helpers & TOTP/backup codes
- SMTP mailer templates & HTML escaping
- Programmatic API keys (Bearer & X-API-Key, role cap, revocation, expiry, session-only guards)
- MFA enrolment, login challenge, replay protection, backup code consumption, disable
- Password reset flow & anti-enumeration
- Email invitations & role management
- Multi-channel alerts (Slack/Teams/Discord/Email/PagerDuty/Webhook + SSRF + HMAC)
- Finding ownership, SLA due dates, overdue filters & comments
- Security audit log & GDPR user/organisation deletion
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

PASSWORD = "Correct-Horse-Battery-Staple-7!"
PASSWORD_ALT = "correct-horse-battery-staple-9"


async def _register(client, slug: str, domain: str) -> dict:
    resp = await client.post(
        "/api/auth/register",
        json={
            "org_name": f"{slug} Corp",
            "domain": domain,
            "email": f"owner@{domain}",
            "password": PASSWORD,
            "full_name": f"{slug} Owner",
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return {
        "access": data["access_token"],
        "refresh": data["refresh_token"],
        "headers": {"Authorization": f"Bearer {data['access_token']}"},
    }


# --- Pure unit checks (no DB required) --------------------------------------


def test_crypto_roundtrip_and_tamper_detection():
    from core.crypto import DecryptionError, decrypt_secret, encrypt_secret

    ciphertext = encrypt_secret("JBSWY3DPEHPK3PXP")
    assert "JBSWY3DPEHPK3PXP" not in ciphertext
    assert decrypt_secret(ciphertext) == "JBSWY3DPEHPK3PXP"

    with pytest.raises(DecryptionError):
        decrypt_secret(ciphertext[:-4] + "XXXX")


def test_totp_and_backup_code_lifecycle():
    from core.mfa import (
        generate_backup_codes,
        generate_totp_secret,
        provisioning_uri,
        totp_at,
        verify_and_consume_backup_code,
        verify_totp_step,
    )

    secret = generate_totp_secret()
    uri = provisioning_uri(secret=secret, email="alice@acme.example")
    assert uri.startswith("otpauth://totp/")
    assert secret in uri

    ts = 1_700_000_000.0
    code = totp_at(secret, for_time=ts)
    assert len(code) == 6 and code.isdigit()
    assert verify_totp_step(secret, code, for_time=ts) == int(ts // 30)
    assert verify_totp_step(secret, "000000" if code != "000000" else "999999", for_time=ts) is None

    plain, hashed = generate_backup_codes()
    assert len(plain) == 10 and len(hashed) == 10
    ok, remaining = verify_and_consume_backup_code(hashed, plain[0].lower().replace("-", ""))
    assert ok is True
    assert len(remaining) == 9
    ok2, _ = verify_and_consume_backup_code(remaining, plain[0])
    assert ok2 is False


def test_mailer_escapes_html_and_skips_when_unconfigured(monkeypatch):
    from config import settings
    from services import mailer

    monkeypatch.setattr(settings, "smtp_host", "")
    assert mailer.send_email(to="a@b.example", subject="x", text_body="hello") is False

    msg = mailer.build_message(
        to=["sec@acme.example", "ops@acme.example"],
        subject="Alert",
        text_body="Plain body",
        html_body="<p>HTML body</p>",
    )
    assert "sec@acme.example" in msg["To"]
    assert "ops@acme.example" in msg["To"]

    sent_payloads = []
    monkeypatch.setattr(settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(mailer, "deliver_smtp", lambda m: sent_payloads.append(m))
    assert (
        mailer.send_invitation_email(
            to="new@acme.example",
            org_name="<script>alert(1)</script>Acme",
            inviter_email="owner@acme.example",
            role="analyst",
            accept_url="https://app.example/accept?t=abc",
            expire_days=7,
        )
        is True
    )
    html_part = sent_payloads[0].get_body(preferencelist=("html",)).get_content()
    assert "<script>" not in html_part
    assert "&lt;script&gt;alert(1)&lt;/script&gt;Acme" in html_part


def test_multi_channel_validators_reject_ssrf_and_bad_hosts():
    from workers import notifier

    # Valid channels
    assert notifier.validate_teams_webhook_url(
        "https://acme.webhook.office.com/webhookb2/abc/IncomingWebhook/def"
    ).startswith("https://")
    assert notifier.validate_discord_webhook_url(
        "https://discord.com/api/webhooks/123456/secret"
    ).startswith("https://")
    assert notifier.validate_generic_webhook_url(
        "https://siem.acme.example/events/surfacewatch"
    ).startswith("https://")
    assert len(notifier.validate_pagerduty_routing_key("a" * 32)) == 32

    # SSRF / protocol rejections
    for bad in [
        "http://siem.acme.example/hook",
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/internal",
        "https://collector.internal/hook",
        "https://user:pass@siem.acme.example/hook",
    ]:
        with pytest.raises(notifier.InvalidChannelConfig):
            notifier.validate_generic_webhook_url(bad)

    with pytest.raises(notifier.InvalidChannelConfig):
        notifier.validate_teams_webhook_url("https://evil.example.com/webhook")
    with pytest.raises(notifier.InvalidChannelConfig):
        notifier.validate_discord_webhook_url("https://discord.com/evil/123")
    with pytest.raises(notifier.InvalidChannelConfig):
        notifier.validate_pagerduty_routing_key("short")


def test_generic_webhook_hmac_signature_and_headers():
    from models.base import NotificationChannelType
    from workers import notifier

    captured: dict = {}

    class _FakeResponse:
        status_code = 200
        text = "ok"

    class _FakeClient:
        def post(self, url, *, content, headers):
            captured["url"] = url
            captured["content"] = content
            captured["headers"] = headers
            return _FakeResponse()

    ok, err = notifier.deliver_channel(
        NotificationChannelType.WEBHOOK,
        {"webhook_url": "https://siem.acme.example/hook", "signing_secret": "super-secret"},
        org_name="Acme Corp",
        findings=[{"title": "RCE", "hostname": "api.acme.example", "severity": "critical"}],
        scan_id="scan-1",
        client=_FakeClient(),
    )
    assert ok is True and err is None
    expected_sig = (
        "sha256="
        + hmac.new(b"super-secret", captured["content"], hashlib.sha256).hexdigest()
    )
    assert captured["headers"]["X-SurfaceWatch-Signature"] == expected_sig
    assert json.loads(captured["content"])["count"] == 1


# --- Full API & DB workflow tests -------------------------------------------


async def test_api_key_lifecycle_scoping_and_restrictions(client):
    org = await _register(client, "Keys", "keys.example")

    # Viewer API key cannot escalate above caller nor hit write endpoints
    created = await client.post(
        "/api/auth/api-keys",
        json={"name": "CI Reader", "role": "viewer", "expires_in_days": 30},
        headers=org["headers"],
    )
    assert created.status_code == 201, created.text
    raw_key = created.json()["api_key"]
    key_id = created.json()["id"]
    assert raw_key.startswith("sw_live_")

    # Works via X-API-Key and Authorization: Bearer
    me_x = await client.get("/api/auth/me", headers={"X-API-Key": raw_key})
    assert me_x.status_code == 200
    me_bearer = await client.get("/api/auth/me", headers={"Authorization": f"Bearer {raw_key}"})
    assert me_bearer.status_code == 200

    # Role restriction respected
    create_finding = await client.post(
        "/api/findings",
        json={"title": "Should be forbidden", "severity": "low"},
        headers={"X-API-Key": raw_key},
    )
    assert create_finding.status_code == 403

    # Even an owner-scoped API key cannot mint keys or touch MFA/account deletion
    owner_key = await client.post(
        "/api/auth/api-keys",
        json={"name": "Automation", "role": "owner"},
        headers=org["headers"],
    )
    assert owner_key.status_code == 201
    raw_owner_key = owner_key.json()["api_key"]
    assert (
        await client.post("/api/auth/mfa/setup", headers={"X-API-Key": raw_owner_key})
    ).status_code == 403
    assert (
        await client.get("/api/auth/api-keys", headers={"X-API-Key": raw_owner_key})
    ).status_code == 403

    # Revoking immediately rejects subsequent requests
    rev = await client.delete(f"/api/auth/api-keys/{key_id}", headers=org["headers"])
    assert rev.status_code == 200
    assert (
        await client.get("/api/auth/me", headers={"X-API-Key": raw_key})
    ).status_code == 401


async def test_mfa_enrolment_challenge_replay_and_backup_codes(client):
    from core.mfa import totp_at

    org = await _register(client, "Mfa", "mfa.example")

    setup = await client.post("/api/auth/mfa/setup", headers=org["headers"])
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]

    # Bad code rejected
    bad = await client.post(
        "/api/auth/mfa/enable", json={"code": "000000"}, headers=org["headers"]
    )
    assert bad.status_code == 400

    # Valid code enables MFA and yields 10 recovery codes
    code_now = totp_at(secret)
    enabled = await client.post(
        "/api/auth/mfa/enable", json={"code": code_now}, headers=org["headers"]
    )
    assert enabled.status_code == 200, enabled.text
    backup_codes = enabled.json()["backup_codes"]
    assert len(backup_codes) == 10

    # Same TOTP step cannot be replayed on login!
    challenge = await client.post(
        "/api/auth/login", json={"email": "owner@mfa.example", "password": PASSWORD}
    )
    assert challenge.status_code == 202
    body = challenge.json()
    assert body["mfa_required"] is True

    replay = await client.post(
        "/api/auth/login/mfa",
        json={"mfa_token": body["mfa_token"], "code": code_now},
    )
    assert replay.status_code == 401

    # Single-use backup code works once, then fails if re-used
    login_backup = await client.post(
        "/api/auth/login/mfa",
        json={"mfa_token": body["mfa_token"], "code": backup_codes[0]},
    )
    assert login_backup.status_code == 200, login_backup.text
    access = login_backup.json()["access_token"]

    challenge2 = await client.post(
        "/api/auth/login", json={"email": "owner@mfa.example", "password": PASSWORD}
    )
    assert challenge2.status_code == 202
    reused_backup = await client.post(
        "/api/auth/login/mfa",
        json={"mfa_token": challenge2.json()["mfa_token"], "code": backup_codes[0]},
    )
    assert reused_backup.status_code == 401

    # Disable MFA using second backup code + current password
    disabled = await client.post(
        "/api/auth/mfa/disable",
        json={"current_password": PASSWORD, "code": backup_codes[1]},
        headers={"Authorization": f"Bearer {access}"},
    )
    assert disabled.status_code == 200

    # Next login goes straight to 200 TokenPair
    direct = await client.post(
        "/api/auth/login", json={"email": "owner@mfa.example", "password": PASSWORD}
    )
    assert direct.status_code == 200


async def test_password_reset_flow_and_session_revocation(client, monkeypatch):
    from services import mailer

    captured_urls: list[str] = []

    def _capture_reset(*, to: str, reset_url: str, ttl_minutes: int) -> bool:
        captured_urls.append(reset_url)
        return True

    monkeypatch.setattr(mailer, "send_password_reset_email", _capture_reset)

    org = await _register(client, "Reset", "reset.example")

    # Anti-enumeration: unknown address also returns 200
    unknown = await client.post(
        "/api/auth/password/forgot", json={"email": "nobody@unknown.example"}
    )
    assert unknown.status_code == 200
    assert len(captured_urls) == 0

    known = await client.post(
        "/api/auth/password/forgot", json={"email": "owner@reset.example"}
    )
    assert known.status_code == 200
    assert len(captured_urls) == 1

    token = parse_qs(urlparse(captured_urls[0]).query)["token"][0]
    done = await client.post(
        "/api/auth/password/reset",
        json={"token": token, "new_password": PASSWORD_ALT},
    )
    assert done.status_code == 200, done.text

    # Single-use: repeating token fails
    reuse = await client.post(
        "/api/auth/password/reset",
        json={"token": token, "new_password": PASSWORD},
    )
    assert reuse.status_code == 400

    # Old refresh token revoked
    old_refresh = await client.post(
        "/api/auth/refresh", json={"refresh_token": org["refresh"]}
    )
    assert old_refresh.status_code == 401

    # New password logs in
    new_login = await client.post(
        "/api/auth/login", json={"email": "owner@reset.example", "password": PASSWORD_ALT}
    )
    assert new_login.status_code == 200


async def test_invitations_role_updates_and_gdpr_deletion(client, monkeypatch, tmp_path):
    from config import settings
    from db.database import session_scope
    from models import AuditLog
    from services import mailer

    monkeypatch.setattr(settings, "smtp_host", "")
    monkeypatch.setattr(settings, "report_output_dir", str(tmp_path))

    org = await _register(client, "Team", "team.example")
    monkeypatch.setattr(mailer, "send_invitation_email", lambda **kw: False)

    # Create invitation -> unconfigured SMTP returns invite_url for copying
    inv = await client.post(
        "/api/auth/invitations",
        json={"email": "alice@team.example", "role": "analyst", "full_name": "Alice Analyst"},
        headers=org["headers"],
    )
    assert inv.status_code == 201, inv.text
    assert inv.json()["email_sent"] is False
    invite_url = inv.json()["invite_url"]
    assert invite_url
    token = parse_qs(urlparse(invite_url).query)["token"][0]

    # Accept invitation
    accepted = await client.post(
        "/api/auth/invitations/accept",
        json={"token": token, "password": PASSWORD_ALT},
    )
    assert accepted.status_code == 201, accepted.text
    alice_headers = {"Authorization": f"Bearer {accepted.json()['access_token']}"}
    alice_id = (await client.get("/api/auth/me", headers=alice_headers)).json()["id"]

    # Non-admin cannot view audit logs
    assert (await client.get("/api/audit-logs", headers=alice_headers)).status_code == 403

    # Owner promotes Alice to admin, then sole owner cannot delete self yet
    promoted = await client.patch(
        f"/api/auth/users/{alice_id}/role",
        json={"role": "admin"},
        headers=org["headers"],
    )
    assert promoted.status_code == 200
    assert promoted.json()["role"] == "admin"

    sole_owner_del = await client.request(
        "DELETE",
        "/api/auth/me",
        json={"current_password": PASSWORD},
        headers=org["headers"],
    )
    assert sole_owner_del.status_code == 400

    # Alice deletes her own account (anonymises actor_user_id on audit logs)
    alice_del = await client.request(
        "DELETE",
        "/api/auth/me",
        json={"current_password": PASSWORD_ALT},
        headers=alice_headers,
    )
    assert alice_del.status_code == 200

    with session_scope() as session:
        rows = session.query(AuditLog).filter(AuditLog.actor_email == "alice@team.example").all()
        assert rows
        assert all(r.actor_user_id is None for r in rows)

    # Create a report file inside report_output_dir and delete the whole organisation
    org_id = (await client.get("/api/auth/organisation", headers=org["headers"])).json()["id"]
    org_dir = Path(tmp_path) / org_id
    org_dir.mkdir(parents=True, exist_ok=True)
    dummy_pdf = org_dir / "report.pdf"
    dummy_pdf.write_bytes(b"%PDF-1.4\n")

    from models import Report

    with session_scope() as session:
        session.add(
            Report(
                org_id=uuid.UUID(org_id),
                generated_at=datetime.now(timezone.utc),
                file_path=str(dummy_pdf),
                title="Test PDF",
                format="pdf",
                status="ready",
            )
        )

    wrong_name = await client.request(
        "DELETE",
        "/api/auth/organisation",
        json={"current_password": PASSWORD, "confirm_org_name": "Wrong"},
        headers=org["headers"],
    )
    assert wrong_name.status_code == 400

    deleted = await client.request(
        "DELETE",
        "/api/auth/organisation",
        json={"current_password": PASSWORD, "confirm_org_name": "Team Corp"},
        headers=org["headers"],
    )
    assert deleted.status_code == 200
    assert not dummy_pdf.exists()
    assert (await client.get("/api/auth/me", headers=org["headers"])).status_code == 401


async def test_finding_ownership_due_dates_overdue_and_comments(client):
    org = await _register(client, "Flow", "flow.example")

    member = await client.post(
        "/api/auth/users",
        json={"email": "analyst@flow.example", "password": PASSWORD_ALT, "role": "analyst"},
        headers=org["headers"],
    )
    assert member.status_code == 201
    analyst_id = member.json()["id"]

    analyst_login = await client.post(
        "/api/auth/login",
        json={"email": "analyst@flow.example", "password": PASSWORD_ALT},
    )
    analyst_headers = {"Authorization": f"Bearer {analyst_login.json()['access_token']}"}

    past_due = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    f1 = (
        await client.post(
            "/api/findings",
            json={"title": "Exposed Admin Console", "severity": "critical"},
            headers=org["headers"],
        )
    ).json()

    patched = await client.patch(
        f"/api/findings/{f1['id']}",
        json={"assignee_id": analyst_id, "due_at": past_due},
        headers=org["headers"],
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["assignee_id"] == analyst_id
    assert patched.json()["assignee_email"] == "analyst@flow.example"

    overdue_list = await client.get(
        f"/api/findings?overdue=true&assignee_id={analyst_id}",
        headers=org["headers"],
    )
    assert overdue_list.status_code == 200
    assert overdue_list.json()["total"] == 1

    # Owner posts a comment; analyst cannot delete owner's comment, owner can
    c = await client.post(
        f"/api/findings/{f1['id']}/comments",
        json={"body": "Confirmed from external scan."},
        headers=org["headers"],
    )
    assert c.status_code == 201
    comment_id = c.json()["id"]

    denied_del = await client.delete(
        f"/api/findings/{f1['id']}/comments/{comment_id}", headers=analyst_headers
    )
    assert denied_del.status_code == 403

    fetched = await client.get(f"/api/findings/{f1['id']}", headers=org["headers"])
    assert fetched.json()["comment_count"] == 1

    ok_del = await client.delete(
        f"/api/findings/{f1['id']}/comments/{comment_id}", headers=org["headers"]
    )
    assert ok_del.status_code == 200


async def test_alert_channels_crud_and_multichannel_fanout(client, monkeypatch):
    from workers import notifier

    org = await _register(client, "Alerts", "alerts.example")
    org_id = (await client.get("/api/auth/organisation", headers=org["headers"])).json()["id"]

    # SSRF target rejected at API boundary
    bad = await client.post(
        "/api/alerts/channels",
        json={
            "name": "Metadata",
            "channel_type": "webhook",
            "min_severity": "high",
            "webhook_url": "https://169.254.169.254/latest",
        },
        headers=org["headers"],
    )
    assert bad.status_code == 422

    teams = await client.post(
        "/api/alerts/channels",
        json={
            "name": "Teams SecOps",
            "channel_type": "teams",
            "min_severity": "high",
            "webhook_url": "https://org.webhook.office.com/webhookb2/tenant/IncomingWebhook/secret",
        },
        headers=org["headers"],
    )
    assert teams.status_code == 201, teams.text
    assert "secret" not in json.dumps(teams.json())

    email_chan = await client.post(
        "/api/alerts/channels",
        json={
            "name": "SOC Email",
            "channel_type": "email",
            "min_severity": "medium",
            "recipients": ["soc@alerts.example"],
        },
        headers=org["headers"],
    )
    assert email_chan.status_code == 201

    delivered: list[tuple[str, int]] = []

    def _fake_deliver(ctype, config, *, org_name, findings, scan_id=None, client=None):
        delivered.append((ctype.value, len(findings)))
        return True, None

    monkeypatch.setattr(notifier, "deliver_channel", _fake_deliver)

    # 1 high + 1 medium: Teams gets 1 (high), Email gets 2 (medium+high)
    res = notifier.notify_critical.run(
        org_id,
        [
            {"title": "High CVE", "hostname": "a.alerts.example", "severity": "high"},
            {"title": "Med Config", "hostname": "b.alerts.example", "severity": "medium"},
        ],
        "scan-99",
    )
    assert res["sent"] is True
    assert ("teams", 1) in delivered
    assert ("email", 2) in delivered
