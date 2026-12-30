"""OIDC Authorization Code + PKCE helpers.

Handles:
- Provider discovery via ``.well-known/openid-configuration``
- PKCE S256 verifier/challenge generation
- Authorization code + code_verifier exchange
- ID token signature verification against the issuer's JWKS + nonce validation
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

from config import settings
from workers.safe_http import UnsafeAddressError, safe_async_client


class OidcError(RuntimeError):
    """Raised when an OIDC discovery, token exchange, or validation step fails."""


@dataclass(frozen=True)
class OidcIdentity:
    subject: str
    email: str
    email_verified: bool
    name: str | None
    issuer: str


def generate_pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, code_challenge) per RFC 7636 S256."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


async def discover_provider(issuer_url: str) -> dict[str, Any]:
    """Fetch OpenID Provider configuration metadata over SSRF-pinned HTTPS."""
    base = issuer_url.rstrip("/")
    discovery_url = f"{base}/.well-known/openid-configuration"
    try:
        async with safe_async_client(
            timeout=httpx.Timeout(10.0),
            follow_redirects=False,
            headers={"User-Agent": settings.http_user_agent},
        ) as client:
            resp = await client.get(discovery_url)
    except (UnsafeAddressError, httpx.HTTPError) as exc:
        raise OidcError(f"Could not reach OIDC discovery endpoint: {exc}") from exc

    if resp.status_code != 200:
        raise OidcError(f"OIDC discovery returned HTTP {resp.status_code}")

    try:
        data = resp.json()
    except ValueError as exc:
        raise OidcError("OIDC discovery returned invalid JSON") from exc

    required = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")
    for field in required:
        if not isinstance(data.get(field), str) or not data[field].startswith("https://"):
            raise OidcError(f"OIDC metadata missing valid HTTPS '{field}'")

    if data["issuer"].rstrip("/") != base:
        raise OidcError("OIDC discovery issuer does not match configured issuer URL")
    return data


def build_authorize_url(
    *,
    authorization_endpoint: str,
    client_id: str,
    redirect_uri: str,
    scopes: str,
    state: str,
    nonce: str,
    code_challenge: str,
) -> str:
    params = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scopes or "openid email profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    sep = "&" if "?" in authorization_endpoint else "?"
    return f"{authorization_endpoint}{sep}{params}"


async def exchange_code_and_verify(
    *,
    metadata: dict[str, Any],
    client_id: str,
    client_secret: str | None,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    expected_nonce: str,
) -> OidcIdentity:
    """Exchange code + PKCE verifier at token_endpoint and validate id_token JWT."""
    token_data: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "code_verifier": code_verifier,
    }
    if client_secret:
        token_data["client_secret"] = client_secret

    try:
        async with safe_async_client(
            timeout=httpx.Timeout(12.0),
            follow_redirects=False,
            headers={"User-Agent": settings.http_user_agent},
        ) as client:
            token_resp = await client.post(metadata["token_endpoint"], data=token_data)
            if token_resp.status_code != 200:
                raise OidcError(
                    f"OIDC token endpoint returned HTTP {token_resp.status_code}"
                )
            tokens_json = token_resp.json()
            raw_id_token = tokens_json.get("id_token")
            if not isinstance(raw_id_token, str) or not raw_id_token:
                raise OidcError("OIDC token response omitted id_token")

            jwks_resp = await client.get(metadata["jwks_uri"])
            if jwks_resp.status_code != 200:
                raise OidcError(f"JWKS endpoint returned HTTP {jwks_resp.status_code}")
            jwks_json = jwks_resp.json()
    except OidcError:
        raise
    except (UnsafeAddressError, httpx.HTTPError, ValueError) as exc:
        raise OidcError(f"OIDC token exchange failed: {exc}") from exc

    return verify_id_token(
        id_token=raw_id_token,
        jwks_json=jwks_json,
        issuer=metadata["issuer"],
        client_id=client_id,
        expected_nonce=expected_nonce,
    )


def verify_id_token(
    *,
    id_token: str,
    jwks_json: dict[str, Any],
    issuer: str,
    client_id: str,
    expected_nonce: str,
) -> OidcIdentity:
    """Validate JWT signature against JWK set plus issuer, audience, and nonce."""
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.InvalidTokenError as exc:
        raise OidcError("Malformed ID token header") from exc

    alg = header.get("alg")
    if alg not in ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"):
        raise OidcError(f"Unsupported ID token signing algorithm: {alg}")

    keys = jwks_json.get("keys")
    if not isinstance(keys, list) or not keys:
        raise OidcError("JWKS document contains no signing keys")

    kid = header.get("kid")
    jwk_dict = next((k for k in keys if kid and k.get("kid") == kid), keys[0] if len(keys) == 1 else None)
    if jwk_dict is None:
        raise OidcError("No matching signing key found in JWKS")

    try:
        signing_key = jwt.PyJWK.from_dict(jwk_dict).key
        claims = jwt.decode(
            id_token,
            signing_key,
            algorithms=[alg],
            audience=client_id,
            issuer=issuer,
            options={"require": ["exp", "sub", "iss", "aud"]},
        )
    except jwt.InvalidTokenError as exc:
        raise OidcError(f"ID token validation failed: {exc}") from exc

    if claims.get("nonce") != expected_nonce:
        raise OidcError("ID token nonce mismatch")

    email = claims.get("email")
    if not isinstance(email, str) or "@" not in email:
        raise OidcError("ID token missing valid email claim")

    email_verified = claims.get("email_verified", False)
    if email_verified is not True:
        raise OidcError("IdP did not mark email_verified=true")

    sub = str(claims["sub"])
    name = claims.get("name") if isinstance(claims.get("name"), str) else None
    return OidcIdentity(
        subject=sub,
        email=email.strip().lower(),
        email_verified=True,
        name=name,
        issuer=issuer,
    )
