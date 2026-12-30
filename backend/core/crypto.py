"""Symmetric authenticated encryption for secrets stored at rest.

Used for TOTP seeds, notification-channel credentials (webhook URLs, signing
secrets, PagerDuty routing keys), and later SSO client secrets.

Uses Fernet (AES-128-CBC + HMAC-SHA256). When ``MFA_ENCRYPTION_KEY`` is unset,
a deterministic 32-byte key is derived from ``JWT_SECRET`` using a fixed domain
separation label so local development needs zero extra secrets while production
can set an independent key.
"""

from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from config import settings


class DecryptionError(ValueError):
    """Raised when ciphertext is malformed or encrypted under another key."""


def _fernet() -> Fernet:
    explicit = settings.mfa_encryption_key.strip()
    if explicit:
        raw = explicit.encode("utf-8")
        try:
            return Fernet(raw)
        except ValueError:
            digest = hashlib.sha256(b"surfacewatch:explicit:" + raw).digest()
            return Fernet(base64.urlsafe_b64encode(digest))

    derived = hashlib.sha256(
        b"surfacewatch:at-rest:v1:" + settings.jwt_secret.encode("utf-8")
    ).digest()
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a UTF-8 secret into an authenticated Fernet token string."""
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(ciphertext: str) -> str:
    """Decrypt and authenticate a stored secret, raising ``DecryptionError`` on failure."""
    try:
        return _fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError) as exc:
        raise DecryptionError("Could not decrypt stored secret") from exc


__all__ = ["DecryptionError", "decrypt_secret", "encrypt_secret"]
