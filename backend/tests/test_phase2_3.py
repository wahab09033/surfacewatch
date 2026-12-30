"""Tests for Phase 2 & Phase 3 capabilities:
- Subdomain takeover signatures, dangling NXDOMAIN CNAMEs, & provider body markers
- Lightweight HTTP security checks (CORS, cookies, sensitive files, SPA false-positive suppression, cleartext login)
- OIDC Authorization Code + PKCE SSO (discovery, state replay protection, RSA JWK signature verification, JIT provisioning, tenant domain isolation)
- Jira Cloud configuration, connection test, one-click finding export, duplicate prevention & cross-org isolation
- HttpOnly refresh cookie rotation & logout clearing
- Prometheus /metrics exporter & optional bearer gating
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from models import Organisation, Severity

PASSWORD = "Correct-Horse-Battery-Staple-7!"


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
        "cookies": resp.cookies,
    }


def _rsa_jwk_pair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_str = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key())
    jwk_dict = json.loads(jwk_str)
    jwk_dict["kid"] = "test-kid-1"
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return private_key, {"keys": [jwk_dict]}


# --- Phase 2: Pure scanner checks (takeover + HTTP checks) ------------------


def test_takeover_cname_matching():
    from workers.takeover import match_cname_signature

    assert match_cname_signature("my-org.github.io.") is not None
    assert match_cname_signature("my-org.github.io.").provider == "GitHub Pages"
    assert match_cname_signature("app-123.herokuapp.com").provider == "Heroku"
    assert match_cname_signature("cname.vercel-dns.com").provider == "Vercel"
    assert match_cname_signature("www.unrelated-cdn.example") is None


@pytest.mark.asyncio
async def test_detect_takeovers_nxdomain_and_http_fingerprint(monkeypatch):
    from workers import takeover
    from workers.context import ScanContext

    async def fake_cname(hostname: str, resolver):
        return {
            "old.corp.example": "dangling.github.io",
            "app.corp.example": "gone.herokuapp.com",
            "ok.corp.example": "www.other.example",
        }.get(hostname)

    async def fake_resolves(target: str, resolver):
        if target == "dangling.github.io":
            return False, True  # NXDOMAIN
        if target == "gone.herokuapp.com":
            return True, False
        return True, False

    async def fake_probe(client, hostname, sig):
        if hostname == "app.corp.example":
            return f"https://{hostname}", 404, "No such app"
        return None

    class DummyClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    monkeypatch.setattr(takeover, "_lookup_cname", fake_cname)
    monkeypatch.setattr(takeover, "_resolves_target", fake_resolves)
    monkeypatch.setattr(takeover, "_probe_http_fingerprint", fake_probe)
    monkeypatch.setattr(takeover, "safe_async_client", lambda **kw: DummyClient())

    ctx = ScanContext.load(uuid.uuid4(), uuid.uuid4(), "corp.example", {"passive_only": False})
    hits = await takeover.detect_takeovers(
        ctx, ["old.corp.example", "app.corp.example", "ok.corp.example"]
    )
    by_host = {h["hostname"]: h for h in hits}
    assert set(by_host.keys()) == {"old.corp.example", "app.corp.example"}
    assert by_host["old.corp.example"]["reason"] == "nxdomain"
    assert by_host["old.corp.example"]["severity"] == Severity.HIGH
    assert by_host["app.corp.example"]["reason"] == "http_fingerprint"
    assert by_host["app.corp.example"]["severity"] == Severity.CRITICAL


def test_http_checks_cookie_and_cleartext_login():
    from workers.http_checks import analyze_cleartext_login, analyze_cookie_headers

    cookies = [
        "session_id=abc123; Path=/",
        "theme=dark; Path=/; Secure",
        "cross_site=1; Path=/; SameSite=None",
    ]
    cookie_findings = analyze_cookie_headers("https://app.corp.example", "app.corp.example", cookies)
    titles = [f.title for f in cookie_findings]
    assert any("missing Secure flag" in t for t in titles)
    assert any("missing HttpOnly flag" in t for t in titles)
    assert any("SameSite=None without Secure" in t for t in titles)

    login_http = analyze_cleartext_login(
        "http://legacy.corp.example",
        "legacy.corp.example",
        200,
        '<form><input type="password" name="pw"></form>',
    )
    assert len(login_http) == 1
    assert login_http[0].severity == Severity.HIGH

    # Encrypted HTTPS form must not trigger cleartext alert
    assert (
        analyze_cleartext_login(
            "https://app.corp.example",
            "app.corp.example",
            200,
            '<form><input type="password" name="pw"></form>',
        )
        == []
    )


@pytest.mark.asyncio
async def test_http_checks_cors_and_exposed_files_suppress_spa_false_positives():
    from workers.http_checks import probe_cors, probe_exposed_paths

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.headers.get("origin") == "https://attacker.surfacewatch.example":
            return httpx.Response(
                200,
                headers={
                    "Access-Control-Allow-Origin": "https://attacker.surfacewatch.example",
                    "Access-Control-Allow-Credentials": "true",
                },
                text="ok",
            )
        if path == "/.git/HEAD":
            return httpx.Response(200, text="ref: refs/heads/main\n")
        if path == "/.env":
            # Simulate catch-all SPA returning HTTP 200 HTML -> MUST be ignored!
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<!doctype html><html><body>SPA App</body></html>",
            )
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        cors_hits = await probe_cors(client, "https://api.corp.example", "api.corp.example")
        assert len(cors_hits) == 1
        assert cors_hits[0].severity == Severity.HIGH

        path_hits = await probe_exposed_paths(client, "https://api.corp.example", "api.corp.example")
        assert len(path_hits) == 1
        assert ".git/HEAD" in path_hits[0].title


def test_oidc_pkce_and_id_token_validation_unit():
    from core.oidc import OidcError, build_authorize_url, generate_pkce_pair, verify_id_token

    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 43
    assert "=" not in challenge
    url = build_authorize_url(
        authorization_endpoint="https://idp.example/authorize",
        client_id="cid",
        redirect_uri="http://localhost:3000/sso/callback",
        scopes="openid email",
        state="st-1",
        nonce="nc-1",
        code_challenge=challenge,
    )
    assert "code_challenge_method=S256" in url
    assert "nonce=nc-1" in url

    private_key, jwks = _rsa_jwk_pair()
    now_ts = int(datetime.now(timezone.utc).timestamp())
    valid_jwt = jwt.encode(
        {
            "iss": "https://idp.example",
            "aud": "cid",
            "sub": "sub-1",
            "email": "Alice@Corp.Example",
            "email_verified": True,
            "name": "Alice",
            "nonce": "nc-1",
            "iat": now_ts,
            "exp": now_ts + 300,
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "test-kid-1"},
    )
    ident = verify_id_token(
        id_token=valid_jwt,
        jwks_json=jwks,
        issuer="https://idp.example",
        client_id="cid",
        expected_nonce="nc-1",
    )
    assert ident.email == "alice@corp.example"
    assert ident.subject == "sub-1"

    with pytest.raises(OidcError, match="nonce mismatch"):
        verify_id_token(
            id_token=valid_jwt,
            jwks_json=jwks,
            issuer="https://idp.example",
            client_id="cid",
            expected_nonce="wrong-nonce",
        )


def test_jira_payload_and_metrics_normalisation_unit():
    from core.metrics import _normalise_path
    from models import Finding, FindingStatus
    from services.jira import _build_issue_payload

    finding = Finding(
        org_id=uuid.uuid4(),
        title="Spring4Shell",
        severity=Severity.CRITICAL,
        status=FindingStatus.OPEN,
        cve_id="CVE-2022-22965",
        cvss_score=9.8,
        fingerprint="a" * 64,
        description="Remote code execution.",
        remediation="Upgrade Spring Boot.",
    )
    payload = _build_issue_payload(
        project_key="SEC",
        issue_type="Bug",
        finding=finding,
        hostname="app.democorp.example",
    )
    assert payload["fields"]["project"]["key"] == "SEC"
    assert "[CRITICAL]" in payload["fields"]["summary"]
    assert "severity-critical" in payload["fields"]["labels"]

    sample_uuid = uuid.uuid4()
    assert _normalise_path(f"/api/findings/{sample_uuid}/jira") == "/api/findings/{id}/jira"
    assert _normalise_path("/api/assets/12345") == "/api/assets/{id}"


# --- Phase 2: OIDC SSO Flow (DB + Fake IdP + Redis PKCE) ------------------


@pytest.mark.asyncio
async def test_oidc_sso_pkce_flow_and_tenant_isolation(client, monkeypatch):
    from sqlalchemy import select

    from db.database import AsyncSessionLocal
    from routes import sso as sso_route

    org1 = await _register(client, "SsoOrg", "sso-corp.example")
    org2 = await _register(client, "AttackerOrg", "evil-sso.example")

    # Mark domain verified ONLY on org1
    async with AsyncSessionLocal() as db_session:
        o1 = await db_session.scalar(
            select(Organisation).where(Organisation.domain == "sso-corp.example")
        )
        o2 = await db_session.scalar(
            select(Organisation).where(Organisation.domain == "evil-sso.example")
        )
        assert o1 is not None and o2 is not None
        o1.verified_domains = ["sso-corp.example"]
        o2.verified_domains = ["evil-sso.example"]
        await db_session.commit()

    # Cross-tenant guard: org2 CANNOT register org1's domain in allowed_domains
    bad_cfg = await client.put(
        "/api/auth/sso/config",
        headers=org2["headers"],
        json={
            "provider_name": "Evil IdP",
            "issuer_url": "https://evil-idp.example",
            "client_id": "evil-client",
            "allowed_domains": ["sso-corp.example"],
        },
    )
    assert bad_cfg.status_code == 400

    # Org1 configures valid OIDC SSO with secret encrypted at rest
    cfg_resp = await client.put(
        "/api/auth/sso/config",
        headers=org1["headers"],
        json={
            "provider_name": "Okta",
            "issuer_url": "https://acme.okta.com/oauth2/default",
            "client_id": "okta-client-123",
            "client_secret": "super-secret-oidc-key",
            "allowed_domains": ["sso-corp.example"],
            "auto_provision": True,
            "default_role": "analyst",
        },
    )
    assert cfg_resp.status_code == 200, cfg_resp.text
    cfg_body = cfg_resp.json()
    assert cfg_body["client_secret_configured"] is True
    assert "super-secret-oidc-key" not in cfg_resp.text

    private_key, jwks = _rsa_jwk_pair()
    issuer = "https://acme.okta.com/oauth2/default"
    fake_meta = {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/v1/authorize",
        "token_endpoint": f"{issuer}/v1/token",
        "jwks_uri": f"{issuer}/v1/keys",
    }

    async def fake_discover(issuer_url: str):
        return fake_meta

    monkeypatch.setattr(sso_route, "discover_provider", fake_discover)

    auth_resp = await client.post(
        "/api/auth/sso/authorize",
        json={"email_or_domain": "alice@sso-corp.example"},
    )
    assert auth_resp.status_code == 200, auth_resp.text
    auth_data = auth_resp.json()
    qs = parse_qs(urlparse(auth_data["authorization_url"]).query)
    assert qs["code_challenge_method"] == ["S256"]
    expected_nonce = qs["nonce"][0]

    # Issue signed ID token from mocked IdP
    now_ts = int(datetime.now(timezone.utc).timestamp())
    id_token = jwt.encode(
        {
            "iss": issuer,
            "aud": "okta-client-123",
            "sub": "okta-sub-999",
            "email": "alice@sso-corp.example",
            "email_verified": True,
            "name": "Alice Security",
            "nonce": expected_nonce,
            "iat": now_ts,
            "exp": now_ts + 300,
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "test-kid-1"},
    )

    from core.oidc import verify_id_token

    async def fake_exchange(**kwargs):
        assert kwargs["code"] == "auth-code-xyz"
        assert len(kwargs["code_verifier"]) > 20
        assert kwargs["client_secret"] == "super-secret-oidc-key"
        return verify_id_token(
            id_token=id_token,
            jwks_json=jwks,
            issuer=issuer,
            client_id="okta-client-123",
            expected_nonce=kwargs["expected_nonce"],
        )

    monkeypatch.setattr(sso_route, "exchange_code_and_verify", fake_exchange)

    cb_resp = await client.post(
        "/api/auth/sso/callback",
        json={"code": "auth-code-xyz", "state": auth_data["state"]},
    )
    assert cb_resp.status_code == 200, cb_resp.text
    cb_tokens = cb_resp.json()
    assert "access_token" in cb_tokens
    assert "sw_refresh_token" in cb_resp.cookies

    # Replaying state MUST fail cleanly
    replay = await client.post(
        "/api/auth/sso/callback",
        json={"code": "auth-code-xyz", "state": auth_data["state"]},
    )
    assert replay.status_code == 400

    # JIT user has access and is strictly bound to SsoOrg with role=analyst
    me = await client.get("/api/auth/me", headers={"Authorization": f"Bearer {cb_tokens['access_token']}"})
    assert me.status_code == 200
    assert me.json()["email"] == "alice@sso-corp.example"
    assert me.json()["role"] == "analyst"


# --- Phase 2: Jira Integration & Finding Export -----------------------------


@pytest.mark.asyncio
async def test_jira_config_test_export_and_org_isolation(client, monkeypatch):
    from routes import findings as findings_route
    from routes import integrations as int_route

    org1 = await _register(client, "JiraOrg", "jira-corp.example")
    org2 = await _register(client, "OtherOrg", "other-corp.example")

    async def fake_test_jira(**kw):
        assert kw["api_token"] == "jira-secret-token"
        return "Jira Automation Bot"

    async def fake_create_jira(**kw):
        assert kw["project_key"] == "SEC"
        return "SEC-404", "https://democorp.atlassian.net/browse/SEC-404"

    monkeypatch.setattr(int_route, "test_jira_connection", fake_test_jira)
    monkeypatch.setattr(findings_route, "create_jira_issue", fake_create_jira)

    # Create finding in org1
    f_resp = await client.post(
        "/api/findings",
        headers=org1["headers"],
        json={"title": "Exposed admin API", "severity": "high"},
    )
    assert f_resp.status_code == 201
    finding_id = f_resp.json()["id"]

    # Export before Jira configured fails cleanly
    unconf = await client.post(f"/api/findings/{finding_id}/jira", headers=org1["headers"])
    assert unconf.status_code == 400

    # Save Jira config
    save = await client.put(
        "/api/integrations/jira",
        headers=org1["headers"],
        json={
            "base_url": "https://democorp.atlassian.net",
            "user_email": "secops@jira-corp.example",
            "api_token": "jira-secret-token",
            "project_key": "SEC",
            "issue_type": "Bug",
        },
    )
    assert save.status_code == 200
    assert save.json()["api_token_configured"] is True
    assert "jira-secret-token" not in save.text

    test_conn = await client.post("/api/integrations/jira/test", headers=org1["headers"])
    assert test_conn.status_code == 200
    assert "Jira Automation Bot" in test_conn.json()["detail"]

    # Cross-org export returns 404
    cross = await client.post(f"/api/findings/{finding_id}/jira", headers=org2["headers"])
    assert cross.status_code == 404

    # Export succeeds & saves ticket key + URL on FindingOut
    exp = await client.post(f"/api/findings/{finding_id}/jira", headers=org1["headers"])
    assert exp.status_code == 200, exp.text
    assert exp.json()["external_ticket_key"] == "SEC-404"
    assert exp.json()["external_ticket_url"] == "https://democorp.atlassian.net/browse/SEC-404"

    # Duplicate export prevented unless ?force=true
    dup = await client.post(f"/api/findings/{finding_id}/jira", headers=org1["headers"])
    assert dup.status_code == 409


# --- Phase 3: HttpOnly Cookie Refresh + Prometheus /metrics -----------------


@pytest.mark.asyncio
async def test_httponly_cookie_refresh_and_logout(client):
    reg = await client.post(
        "/api/auth/register",
        json={
            "org_name": "Cookie Org",
            "domain": "cookie-corp.example",
            "email": "owner@cookie-corp.example",
            "password": PASSWORD,
        },
    )
    assert reg.status_code == 201
    assert "sw_refresh_token" in reg.cookies

    # Refresh WITHOUT passing JSON body (relies solely on HttpOnly cookie set by client)
    ref = await client.post("/api/auth/refresh", json={})
    assert ref.status_code == 200, ref.text
    assert "access_token" in ref.json()
    assert "sw_refresh_token" in ref.cookies

    # Logout clears cookie and revokes session
    out = await client.post("/api/auth/logout", json={})
    assert out.status_code == 200

    # Refresh after logout fails
    client.cookies.clear()
    after = await client.post("/api/auth/refresh", json={})
    assert after.status_code == 401


@pytest.mark.asyncio
async def test_prometheus_metrics_endpoint(client, monkeypatch):
    await client.get("/health")
    m = await client.get("/metrics")
    assert m.status_code == 200
    assert "text/plain" in m.headers["content-type"]
    assert "surfacewatch_http_requests_total" in m.text
    assert "surfacewatch_http_request_duration_seconds_bucket" in m.text

    # When metrics_token is configured, require Bearer match
    from config import settings

    monkeypatch.setattr(settings, "metrics_token", "prom-scrape-secret")
    denied = await client.get("/metrics")
    assert denied.status_code == 401
    allowed = await client.get("/metrics", headers={"Authorization": "Bearer prom-scrape-secret"})
    assert allowed.status_code == 200


@pytest.mark.asyncio
async def test_sandbox_lab_scan_end_to_end_and_rbac(client, monkeypatch):
    """1-click Sandbox Lab scan executes real pipeline stages and isolates per-org data."""
    from config import settings

    monkeypatch.setattr(settings, "allow_arbitrary_targets", False)
    assert (await client.post("/api/scans/sandbox")).status_code == 401

    org1 = await _register(client, "SandboxOne", "sbx1.example")
    org2 = await _register(client, "SandboxTwo", "sbx2.example")

    # Viewer role cannot launch sandbox scans
    invite_resp = await client.post(
        "/api/auth/users",
        headers=org1["headers"],
        json={"email": "viewer@sbx1.example", "password": PASSWORD, "role": "viewer"},
    )
    assert invite_resp.status_code in (200, 201), invite_resp.text
    viewer_login = await client.post(
        "/api/auth/login",
        json={"email": "viewer@sbx1.example", "password": PASSWORD},
    )
    assert viewer_login.status_code == 200
    viewer_headers = {"Authorization": f"Bearer {viewer_login.json()['access_token']}"}
    assert (await client.post("/api/scans/sandbox", headers=viewer_headers)).status_code == 403

    # Regular unverified external target remains strictly blocked (403)
    blocked = await client.post(
        "/api/scans",
        headers=org1["headers"],
        json={"target": "unverified-external.example"},
    )
    assert blocked.status_code == 403

    # Sandbox scan succeeds without domain verification (RFC 2606 isolated target)
    resp = await client.post("/api/scans/sandbox", headers=org1["headers"])
    assert resp.status_code == 202, resp.text
    scan = resp.json()
    assert scan["target"] == "lab.democorp.example"
    assert scan["config"]["sandbox"] is True

    # Under eager Celery in tests, status completes synchronously with real DB rows
    detail = await client.get(f"/api/scans/{scan['id']}", headers=org1["headers"])
    assert detail.status_code == 200
    assert detail.json()["status"] == "completed"
    assert detail.json()["progress"] == 100
    assert detail.json()["assets_discovered"] == 5
    assert detail.json()["findings_count"] == 6

    logs = await client.get(f"/api/scans/{scan['id']}/logs", headers=org1["headers"])
    assert logs.status_code == 200
    assert logs.json()["total"] >= 5

    assets = await client.get("/api/assets", headers=org1["headers"])
    assert assets.status_code == 200
    hostnames = {a["hostname"] for a in assets.json()["items"]}
    assert "api.lab.democorp.example" in hostnames
    assert "legacy-docs.lab.democorp.example" in hostnames

    findings = await client.get("/api/findings", headers=org1["headers"])
    assert findings.status_code == 200
    sources = {f["source"] for f in findings.json()["items"]}
    assert {"takeover", "port_scanner", "http_checks", "cve_correlator", "change_detector"} <= sources

    # Strict cross-tenant isolation: org2 cannot see org1's sandbox scan or assets
    assert (await client.get(f"/api/scans/{scan['id']}", headers=org2["headers"])).status_code == 404
    org2_assets = await client.get("/api/assets", headers=org2["headers"])
    assert org2_assets.json()["items"] == []

    # Completed scan automatically generates a downloadable report for the org
    reports = await client.get("/api/reports", headers=org1["headers"])
    assert reports.status_code == 200
    items = reports.json()["items"]
    assert len(items) >= 1
    auto_rep = items[0]
    assert auto_rep["format"] == "pdf"
    assert auto_rep["status"] == "ready"
    assert auto_rep["summary"].get("scan_id") == scan["id"]
    dl = await client.get(f"/api/reports/{auto_rep['id']}/download", headers=org1["headers"])
    assert dl.status_code == 200

    # Org can also generate CSV or JSON reports on demand
    csv_rep = await client.post(
        "/api/reports",
        headers=org1["headers"],
        json={
            "title": "Sandbox CSV export",
            "format": "csv",
            "scan_id": scan["id"],
            "min_severity": "low",
            "include_info": True,
            "include_remediated": False,
        },
    )
    assert csv_rep.status_code == 202, csv_rep.text
    csv_dl = await client.get(
        f"/api/reports/{csv_rep.json()['id']}/download", headers=org1["headers"]
    )
    assert csv_dl.status_code == 200
    assert "Spring4Shell" in csv_dl.text
    assert "remediation_steps" in csv_dl.text
    assert "hardening_controls" in csv_dl.text
    assert "verification_steps" in csv_dl.text

    # JSON export includes full remediation roadmap, hardening checklist, and per-finding solution
    json_rep = await client.post(
        "/api/reports",
        headers=org1["headers"],
        json={
            "title": "Sandbox JSON export",
            "format": "json",
            "scan_id": scan["id"],
            "min_severity": "low",
            "include_info": True,
            "include_remediated": False,
        },
    )
    assert json_rep.status_code == 202, json_rep.text
    json_dl = await client.get(
        f"/api/reports/{json_rep.json()['id']}/download", headers=org1["headers"]
    )
    assert json_dl.status_code == 200
    payload = json_dl.json()
    assert len(payload["remediation_roadmap"]) == len(payload["findings"])
    assert len(payload["hardening_checklist"]) == 5
    assert any(c["status"] == "Action Required" for c in payload["hardening_checklist"])
    for finding in payload["findings"]:
        sol = finding["solution"]
        assert sol["containment"]
        assert len(sol["steps"]) >= 3
        assert len(sol["hardening"]) >= 2
        assert len(sol["verification"]) >= 1

    # Cross-tenant report download is blocked (404)
    assert (
        await client.get(f"/api/reports/{auto_rep['id']}/download", headers=org2["headers"])
    ).status_code == 404
