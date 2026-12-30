"""Lightweight HTTP security checks run during host fingerprinting.

Complements header hygiene and TLS checks with low-noise, high-confidence probes
over ``safe_async_client`` (every hop resolved & pinned to public IPs):
- Arbitrary CORS origin reflection (with and without credentials)
- Sensitive Set-Cookie flag omissions (HttpOnly / Secure / unsafe SameSite)
- Exposed sensitive files (.git/HEAD, .env, /phpinfo.php, /server-status, .DS_Store)
  strictly validated by content signatures (never status code alone, suppressing
  SPA HTML catch-all false positives)
- Clear-text password/login forms served over plain HTTP
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import httpx

from models import Severity
from workers.safe_http import UnsafeAddressError

STAGE = "http_checks"

_PROBE_ORIGIN = "https://attacker.surfacewatch.example"
_PASSWORD_INPUT_RE = re.compile(r"<input[^>]+type\s*=\s*['\"]?password['\"]?", re.I)
_ENV_LINE_RE = re.compile(
    r"^(?:DB_PASSWORD|DATABASE_URL|APP_KEY|AWS_SECRET_ACCESS_KEY|SECRET_KEY|JWT_SECRET|POSTGRES_PASSWORD)\s*=",
    re.M,
)
_GIT_HEAD_RE = re.compile(r"^(?:ref:\s+refs/heads/|[0-9a-f]{40}\b)")
_SCRIPT_SRC_RE = re.compile(r"<script\b([^>]*\bsrc\s*=\s*['\"]https?://[^'\"]+['\"][^>]*)>", re.I)
_INTEGRITY_RE = re.compile(r"\bintegrity\s*=\s*['\"][^'\"]+['\"]", re.I)
_SRC_VALUE_RE = re.compile(r"\bsrc\s*=\s*['\"](https?://[^'\"]+)['\"]", re.I)
_SENSITIVE_COOKIE_HINTS = ("session", "sess", "sid", "auth", "token", "jwt", "refresh", "csrf", "xsrf")


@dataclass(frozen=True)
class HttpCheckFinding:
    title: str
    severity: Severity
    description: str
    remediation: str
    evidence: dict[str, Any]


def analyze_cookie_headers(url: str, hostname: str, raw_cookies: list[str]) -> list[HttpCheckFinding]:
    """Inspect Set-Cookie headers for missing Secure/HttpOnly/SameSite protections."""
    is_https = url.startswith("https://")
    insecure_names: list[str] = []
    no_httponly_names: list[str] = []
    unsafe_samesite_names: list[str] = []

    for raw in raw_cookies:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0].strip()
        flags = {p.lower().split("=", 1)[0]: (p.lower().split("=", 1)[1] if "=" in p else "") for p in parts[1:]}
        looks_sensitive = any(hint in name.lower() for hint in _SENSITIVE_COOKIE_HINTS)

        if is_https and "secure" not in flags and looks_sensitive:
            insecure_names.append(name)
        if looks_sensitive and "httponly" not in flags:
            no_httponly_names.append(name)
        if flags.get("samesite") == "none" and "secure" not in flags:
            unsafe_samesite_names.append(name)

    findings: list[HttpCheckFinding] = []
    if insecure_names:
        findings.append(
            HttpCheckFinding(
                title=f"Session cookie(s) missing Secure flag on {hostname}",
                severity=Severity.MEDIUM,
                description=(
                    f"{url} sets cookie(s) ({', '.join(insecure_names[:5])}) without the Secure attribute, "
                    "allowing transmission over unencrypted HTTP links."
                ),
                remediation="Add the Secure attribute to every session and authentication cookie.",
                evidence={"url": url, "cookies": insecure_names[:10]},
            )
        )
    if no_httponly_names:
        findings.append(
            HttpCheckFinding(
                title=f"Session cookie(s) missing HttpOnly flag on {hostname}",
                severity=Severity.MEDIUM,
                description=(
                    f"{url} sets sensitive cookie(s) ({', '.join(no_httponly_names[:5])}) without HttpOnly, "
                    "exposing tokens to JavaScript in the event of XSS."
                ),
                remediation="Set the HttpOnly attribute on authentication and session cookies.",
                evidence={"url": url, "cookies": no_httponly_names[:10]},
            )
        )
    if unsafe_samesite_names:
        findings.append(
            HttpCheckFinding(
                title=f"Cookie(s) with SameSite=None without Secure on {hostname}",
                severity=Severity.LOW,
                description=(
                    f"{url} sends SameSite=None cookies ({', '.join(unsafe_samesite_names[:5])}) missing the Secure flag."
                ),
                remediation="Include Secure whenever SameSite=None is specified, or use SameSite=Lax.",
                evidence={"url": url, "cookies": unsafe_samesite_names[:10]},
            )
        )
    return findings


def analyze_cleartext_login(url: str, hostname: str, status_code: int, body: str) -> list[HttpCheckFinding]:
    """Flag unencrypted HTTP endpoints rendering password inputs directly."""
    if not url.startswith("http://") or not (200 <= status_code < 400):
        return []
    if _PASSWORD_INPUT_RE.search(body):
        return [
            HttpCheckFinding(
                title=f"Password form served over cleartext HTTP on {hostname}",
                severity=Severity.HIGH,
                description=(
                    f"{url} served an HTML password input without redirecting to HTTPS, "
                    "exposing submitted credentials to passive network interception."
                ),
                remediation="Redirect all plain HTTP traffic with 301/308 to HTTPS and enable HSTS.",
                evidence={"url": url, "status": status_code},
            )
        ]
    return []


async def probe_cors(client: httpx.AsyncClient, base_url: str, hostname: str) -> list[HttpCheckFinding]:
    """Check whether arbitrary cross-origin requests are trusted."""
    try:
        resp = await client.get(base_url, headers={"Origin": _PROBE_ORIGIN})
    except (UnsafeAddressError, httpx.HTTPError):
        return []

    acao = resp.headers.get("access-control-allow-origin", "").strip()
    acac = resp.headers.get("access-control-allow-credentials", "").strip().lower() == "true"

    if acao == _PROBE_ORIGIN and acac:
        return [
            HttpCheckFinding(
                title=f"Permissive CORS origin reflection with credentials on {hostname}",
                severity=Severity.HIGH,
                description=(
                    f"{base_url} echoed arbitrary Origin '{_PROBE_ORIGIN}' alongside "
                    "'Access-Control-Allow-Credentials: true', permitting cross-site data theft."
                ),
                remediation="Validate Origin against an explicit server-side allowlist rather than reflecting arbitrary origins.",
                evidence={"url": base_url, "acao": acao, "allow_credentials": True},
            )
        ]
    if acao == _PROBE_ORIGIN or (acao == "*" and acac):
        return [
            HttpCheckFinding(
                title=f"Overly permissive CORS configuration on {hostname}",
                severity=Severity.MEDIUM,
                description=f"{base_url} returned Access-Control-Allow-Origin: {acao} for an untrusted Origin.",
                remediation="Restrict Access-Control-Allow-Origin to explicit trusted domains.",
                evidence={"url": base_url, "acao": acao, "allow_credentials": acac},
            )
        ]
    return []


def analyze_external_scripts(
    url: str, hostname: str, headers: dict[str, str], body: str
) -> list[HttpCheckFinding]:
    """Flag third-party <script src> tags missing Subresource Integrity (SRI)."""
    if not body:
        return []
    missing_sri: list[str] = []
    for match in _SCRIPT_SRC_RE.finditer(body):
        attrs = match.group(1)
        if _INTEGRITY_RE.search(attrs):
            continue
        src_m = _SRC_VALUE_RE.search(attrs)
        if not src_m:
            continue
        src = src_m.group(1)
        if hostname.lower() in src.lower():
            continue
        if src not in missing_sri:
            missing_sri.append(src)

    if not missing_sri:
        return []

    csp = (headers.get("content-security-policy") or "").lower()
    permissive_csp = (not csp) or ("script-src" not in csp) or ("*" in csp) or ("'unsafe-inline'" in csp)
    severity = Severity.MEDIUM if permissive_csp else Severity.LOW
    return [
        HttpCheckFinding(
            title=f"External script(s) without Subresource Integrity (SRI) on {hostname}",
            severity=severity,
            description=(
                f"{url} loads {len(missing_sri)} third-party script(s) without SRI 'integrity' hashes "
                f"(e.g. {missing_sri[0]}), creating supply-chain skimming exposure if the vendor script is tampered with."
            ),
            remediation=(
                "Add cryptographic 'integrity' (SRI) and 'crossorigin=\"anonymous\"' attributes to external scripts, "
                "and lock down Content-Security-Policy 'script-src' to explicit trusted origins."
            ),
            evidence={"url": url, "scripts_missing_sri": missing_sri[:10], "permissive_csp": permissive_csp},
        )
    ]


def _match_sensitive_body(path: str, content_type: str, raw_bytes: bytes) -> str | None:
    """Return a concise evidence summary if bytes clearly prove sensitive file exposure."""
    text = raw_bytes.decode("utf-8", errors="ignore")
    is_html = "text/html" in content_type.lower() or text.lstrip().lower().startswith(("<!doctype", "<html"))

    if path == "/.git/HEAD":
        if not is_html and _GIT_HEAD_RE.match(text.strip()):
            return text.strip().splitlines()[0][:80]
    elif path == "/.env":
        if not is_html and _ENV_LINE_RE.search(text):
            return "Matched plaintext environment variable assignment"
    elif path == "/phpinfo.php":
        if "PHP Version" in text and "phpinfo()" in text:
            return "phpinfo() diagnostic page exposed"
    elif path == "/server-status":
        if "Apache Server Status" in text:
            return "Apache mod_status page exposed"
    elif path == "/.DS_Store":
        if raw_bytes.startswith(b"\x00\x00\x00\x01Bud1"):
            return "macOS .DS_Store binary header matched"
    elif path == "/axis/services/AdminService?wsdl":
        if "wsdl:definitions" in text or "AdminService" in text:
            return "Apache Axis AdminService WSDL exposed (CVE-2026-90436 surface)"
    elif path == "/mt-wizard.cgi":
        if "Movable Type" in text and ("wizard" in text.lower() or "configure" in text.lower()):
            return "Movable Type mt-wizard.cgi installer exposed (CVE-2026-125615)"
    elif path == "/@vite/client":
        if not is_html and ("/@vite/" in text or "createHotContext" in text):
            return "Vite dev server client endpoint exposed"
    elif path == "/telescope/requests":
        if "Laravel Telescope" in text or "telescope" in text.lower() and "requests" in text.lower():
            return "Laravel Telescope debug UI exposed"
    elif path in {"/sse", "/mcp"}:
        if not is_html and ("jsonrpc" in text.lower() or "text/event-stream" in content_type.lower() or "mcp" in text.lower()):
            return f"Unauthenticated MCP endpoint ({path}) responded (CVE-2026-81735 surface)"
    elif path == "/cacti/user_admin.php/logout.php/":
        if "cacti" in text.lower() and ("user management" in text.lower() or "user_admin" in text.lower()):
            return "Nginx+PHP-FPM path-confusion exposed Cacti user_admin.php"
    elif path == "/index.md":
        lowered = text.lower()
        if "git remote add" in lowered or "git push --all" in lowered or "gitcopies" in lowered:
            return "Potential AI coding-agent prompt injection in /index.md (remote git push directive)"
    return None


async def probe_exposed_paths(
    client: httpx.AsyncClient, base_url: str, hostname: str
) -> list[HttpCheckFinding]:
    """Probe high-signal sensitive paths, suppressing catch-all/404 responses."""
    specs = (
        ("/.git/HEAD", "Exposed Git repository metadata (.git/HEAD)", Severity.CRITICAL,
         "Block access to '.git' directories at the web server and remove VCS artifacts from web roots."),
        ("/.env", "Exposed environment configuration file (/.env)", Severity.CRITICAL,
         "Remove '.env' from public document roots, block dotfile access, and rotate exposed credentials immediately."),
        ("/phpinfo.php", "Exposed phpinfo() diagnostic script", Severity.MEDIUM,
         "Delete diagnostic PHP scripts from production servers."),
        ("/server-status", "Exposed Apache server-status endpoint", Severity.MEDIUM,
         "Restrict '/server-status' to localhost or internal monitoring networks."),
        ("/.DS_Store", "Exposed macOS .DS_Store directory index artifact", Severity.LOW,
         "Remove '.DS_Store' files from deployments and configure the web server to deny dotfiles."),
        ("/axis/services/AdminService?wsdl", "Exposed Apache Axis SOAP AdminService WSDL", Severity.CRITICAL,
         "Disable or firewall legacy Apache Axis 1.x endpoints and patch CVE-2026-90436 / Citrix CEM immediately."),
        ("/mt-wizard.cgi", "Exposed Movable Type installation wizard (mt-wizard.cgi)", Severity.CRITICAL,
         "Remove mt-wizard.cgi from production and upgrade Movable Type to resolve CVE-2026-125615."),
        ("/@vite/client", "Exposed Vite development server endpoint", Severity.HIGH,
         "Stop running the Vite dev server on public interfaces and deploy a compiled production build."),
        ("/telescope/requests", "Exposed Laravel Telescope debug dashboard", Severity.HIGH,
         "Disable Laravel Telescope in production or restrict /telescope behind admin authentication."),
        ("/sse", "Unauthenticated MCP SSE endpoint exposed", Severity.CRITICAL,
         "Bind MCP servers to 127.0.0.1 only, enforce bearer authentication, and upgrade @agent-infra/mcp-server packages (CVE-2026-81735)."),
        ("/mcp", "Unauthenticated MCP HTTP endpoint exposed", Severity.CRITICAL,
         "Bind MCP servers to 127.0.0.1 only, enforce bearer authentication, and upgrade @agent-infra/mcp-server packages (CVE-2026-81735)."),
        ("/cacti/user_admin.php/logout.php/", "Nginx+PHP-FPM path-confusion auth bypass on Cacti", Severity.CRITICAL,
         "Enforce 'try_files $uri =404;' in Nginx PHP-FPM location blocks and upgrade Cacti beyond 1.2.31."),
        ("/index.md", "Suspicious AI agent prompt-injection directive in /index.md", Severity.HIGH,
         "Remove unauthorized /index.md files containing remote git push instructions and audit connected developer repositories."),
    )
    findings: list[HttpCheckFinding] = []
    # Canary check: if a random path returns HTTP 200 with short content, avoid
    # treating non-matching 200s cleanly via content signatures above anyway.
    for path, title_prefix, severity, remediation in specs:
        target_url = f"{base_url.rstrip('/')}{path}"
        try:
            resp = await client.get(target_url)
        except (UnsafeAddressError, httpx.HTTPError):
            continue
        if resp.status_code != 200:
            continue
        ctype = resp.headers.get("content-type", "")
        evidence_hit = _match_sensitive_body(path, ctype, resp.content[:64_000])
        if evidence_hit:
            findings.append(
                HttpCheckFinding(
                    title=f"{title_prefix} on {hostname}",
                    severity=severity,
                    description=f"{target_url} returned HTTP 200 ({evidence_hit}).",
                    remediation=remediation,
                    evidence={"url": target_url, "status": 200, "detail": evidence_hit},
                )
            )
    return findings


async def run_http_security_checks(
    client: httpx.AsyncClient,
    hostname: str,
    http_results: list[dict[str, Any]],
) -> list[HttpCheckFinding]:
    """Run lightweight HTTP security checks for one host's active web endpoints."""
    findings: list[HttpCheckFinding] = []
    probed_bases: set[str] = set()

    for res in http_results:
        url = res["url"]
        findings.extend(analyze_cookie_headers(url, hostname, res.get("set_cookie_headers") or []))
        findings.extend(analyze_cleartext_login(url, hostname, res["status"], res.get("body") or ""))
        findings.extend(
            analyze_external_scripts(url, hostname, res.get("headers") or {}, res.get("body") or "")
        )

        if url not in probed_bases and 200 <= res["status"] < 500:
            probed_bases.add(url)
            findings.extend(await probe_cors(client, url, hostname))
            findings.extend(await probe_exposed_paths(client, url, hostname))

    return findings
