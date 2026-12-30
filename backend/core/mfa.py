"""RFC 6238 TOTP multi-factor authentication and backup recovery codes.

Pure stdlib TOTP (HMAC-SHA1, 6 digits, 30s period) for full compatibility with
Google Authenticator, 1Password, Authy, Apple Passwords, and Bitwarden.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import struct
import time
from urllib.parse import quote

from config import settings
from core import events

logger = logging.getLogger(__name__)

TOTP_PERIOD_SECONDS = 30
TOTP_DIGITS = 6
TOTP_WINDOW_STEPS = 1  # allows +-30s clock skew
BACKUP_CODE_COUNT = 10


def generate_totp_secret() -> str:
    """Return a 160-bit base32 secret without trailing padding."""
    raw = secrets.token_bytes(20)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def provisioning_uri(*, secret: str, email: str, issuer: str | None = None) -> str:
    """Build an ``otpauth://totp/...`` URI accepted by authenticator apps."""
    label_issuer = (issuer or settings.mfa_issuer_name).strip() or "SurfaceWatch"
    label = f"{quote(label_issuer)}:{quote(email)}"
    return (
        f"otpauth://totp/{label}"
        f"?secret={secret}"
        f"&issuer={quote(label_issuer)}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECONDS}"
    )


def _normalise_secret(secret: str) -> bytes:
    cleaned = secret.strip().replace(" ", "").upper()
    pad_len = (-len(cleaned)) % 8
    return base64.b32decode(cleaned + ("=" * pad_len), casefold=True)


def totp_at(secret: str, for_time: float | None = None) -> str:
    """Compute the 6-digit TOTP code for ``for_time`` (defaults to now)."""
    ts = time.time() if for_time is None else for_time
    counter = int(ts // TOTP_PERIOD_SECONDS)
    key = _normalise_secret(secret)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (
        10**TOTP_DIGITS
    )
    return f"{code_int:0{TOTP_DIGITS}d}"


def verify_totp_step(
    secret: str, code: str, *, for_time: float | None = None, window: int = TOTP_WINDOW_STEPS
) -> int | None:
    """Return the matched time-step index if ``code`` is valid, or None."""
    cleaned = "".join(ch for ch in (code or "").strip() if ch.isdigit())
    if len(cleaned) != TOTP_DIGITS:
        return None
    ts = time.time() if for_time is None else for_time
    current_step = int(ts // TOTP_PERIOD_SECONDS)
    for delta in range(-window, window + 1):
        step = current_step + delta
        if step < 0:
            continue
        candidate = totp_at(secret, for_time=step * TOTP_PERIOD_SECONDS)
        if hmac.compare_digest(candidate, cleaned):
            return step
    return None


async def claim_totp_step(user_id: str, step: int) -> bool:
    """Prevent replay of the same 6-digit TOTP code within its validity window.

    Returns True when the step is unused (or when Redis is unavailable so an
    outage fails open rather than locking out every MFA account).
    """
    key = f"mfa:used:{user_id}:{step}"
    ttl = TOTP_PERIOD_SECONDS * (TOTP_WINDOW_STEPS * 2 + 1)
    try:
        client = events.async_redis()
        claimed = await client.set(key, "1", ex=ttl, nx=True)
        return bool(claimed)
    except Exception:
        logger.warning("mfa replay cache unavailable; failing open", exc_info=True)
        return True


def generate_backup_codes(count: int = BACKUP_CODE_COUNT) -> tuple[list[str], list[str]]:
    """Return ``(plaintext_codes, sha256_hashes)``.

    Codes look like ``AB3D-9K2F`` (8 hex/alphanumeric characters from CSPRNG,
    grouped for readability).
    """
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    plain: list[str] = []
    hashed: list[str] = []
    for _ in range(count):
        chars = "".join(secrets.choice(alphabet) for _ in range(8))
        code = f"{chars[:4]}-{chars[4:]}"
        plain.append(code)
        hashed.append(hash_backup_code(code))
    return plain, hashed


def hash_backup_code(code: str) -> str:
    normalised = "".join(ch for ch in code.upper() if ch.isalnum())
    return hashlib.sha256(normalised.encode("utf-8")).hexdigest()


def verify_and_consume_backup_code(
    stored_hashes: list[str], candidate: str
) -> tuple[bool, list[str]]:
    """Constant-time check against ``stored_hashes``, removing any matched code."""
    normalised = "".join(ch for ch in (candidate or "").upper() if ch.isalnum())
    if len(normalised) != 8:
        return False, stored_hashes
    candidate_hash = hashlib.sha256(normalised.encode("utf-8")).hexdigest()
    matched_index: int | None = None
    for idx, stored in enumerate(stored_hashes):
        if hmac.compare_digest(stored, candidate_hash):
            matched_index = idx
    if matched_index is None:
        return False, stored_hashes
    remaining = [h for i, h in enumerate(stored_hashes) if i != matched_index]
    return True, remaining


__all__ = [
    "BACKUP_CODE_COUNT",
    "TOTP_DIGITS",
    "TOTP_PERIOD_SECONDS",
    "claim_totp_step",
    "generate_backup_codes",
    "generate_totp_secret",
    "hash_backup_code",
    "provisioning_uri",
    "totp_at",
    "verify_and_consume_backup_code",
    "verify_totp_step",
]
