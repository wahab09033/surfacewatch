"""Subdomain takeover detection for dangling CNAME records.

Checks candidate and discovered hostnames for CNAME records pointing at external
cloud/SaaS providers where either:
1. The CNAME target resolves to NXDOMAIN (dangling delegation), or
2. The target resolves publicly and HTTP probing over ``safe_async_client``
   matches an unclaimed-resource fingerprint for that provider.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from config import settings
from db.database import session_scope
from models import Asset, AssetStatus, Finding, Severity
from workers.context import ScanContext
from workers.safe_http import UnsafeAddressError, safe_async_client

STAGE = "subdomain_takeover"
_DNS_CONCURRENCY = 40
_DNS_TIMEOUT = 3.0


@dataclass(frozen=True)
class TakeoverSignature:
    provider: str
    cname_suffixes: tuple[str, ...]
    body_fingerprints: tuple[str, ...]
    nxdomain_vulnerable: bool
    remediation: str


TAKEOVER_SIGNATURES: tuple[TakeoverSignature, ...] = (
    TakeoverSignature(
        provider="GitHub Pages",
        cname_suffixes=(".github.io", ".github.com"),
        body_fingerprints=("There isn't a GitHub Pages site here.", "For root URLs (like http://example.com/) you must provide an index.html file"),
        nxdomain_vulnerable=True,
        remediation="Remove the CNAME record pointing to GitHub Pages or reclaim the custom domain in your repository Pages settings.",
    ),
    TakeoverSignature(
        provider="Heroku",
        cname_suffixes=(".herokuapp.com", ".herokudns.com"),
        body_fingerprints=("No such app", "herokucdn.com/error-pages/no-such-app.html"),
        nxdomain_vulnerable=True,
        remediation="Delete the stale DNS CNAME record or attach this hostname in Heroku via `heroku domains:add`.",
    ),
    TakeoverSignature(
        provider="Amazon S3",
        cname_suffixes=(".s3.amazonaws.com", ".s3-website", ".amazonaws.com"),
        body_fingerprints=("The specified bucket does not exist", "<Code>NoSuchBucket</Code>"),
        nxdomain_vulnerable=False,
        remediation="Remove the DNS record or recreate the S3 bucket matching the exact hostname under your AWS account.",
    ),
    TakeoverSignature(
        provider="Vercel",
        cname_suffixes=(".vercel-dns.com", ".now.sh"),
        body_fingerprints=("DEPLOYMENT_NOT_FOUND", "The deployment could not be found on Vercel"),
        nxdomain_vulnerable=True,
        remediation="Remove the Vercel CNAME record or rebind the domain inside your Vercel project settings.",
    ),
    TakeoverSignature(
        provider="Netlify",
        cname_suffixes=(".netlify.app", ".netlify.com"),
        body_fingerprints=("Not Found - Request ID:",),
        nxdomain_vulnerable=True,
        remediation="Remove the Netlify CNAME record or verify the custom domain in your active Netlify site.",
    ),
    TakeoverSignature(
        provider="Azure App Service / Cloud",
        cname_suffixes=(".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".trafficmanager.net", ".blob.core.windows.net"),
        body_fingerprints=("404 Web Site not found.", "The resource you are looking for has been removed"),
        nxdomain_vulnerable=True,
        remediation="Delete the stale DNS record or re-provision the Azure resource name immediately.",
    ),
    TakeoverSignature(
        provider="Shopify",
        cname_suffixes=(".myshopify.com", "shops.myshopify.com"),
        body_fingerprints=("Sorry, this shop is currently unavailable.", "Only one step left! To finish setting up your new web address"),
        nxdomain_vulnerable=False,
        remediation="Remove the CNAME record pointing to Shopify or bind the custom domain in your Shopify store admin.",
    ),
    TakeoverSignature(
        provider="Fastly",
        cname_suffixes=(".fastly.net", ".fastlylb.net"),
        body_fingerprints=("Fastly error: unknown domain:",),
        nxdomain_vulnerable=False,
        remediation="Remove the stale Fastly CNAME or add the domain to your active Fastly service configuration.",
    ),
    TakeoverSignature(
        provider="Pantheon",
        cname_suffixes=(".pantheonsite.io",),
        body_fingerprints=("404 error unknown site!", "The gods are wise, but do not know of the site which you seek."),
        nxdomain_vulnerable=True,
        remediation="Delete the Pantheon CNAME record or attach the domain to an active Pantheon environment.",
    ),
    TakeoverSignature(
        provider="Surge.sh",
        cname_suffixes=(".surge.sh",),
        body_fingerprints=("project not found",),
        nxdomain_vulnerable=False,
        remediation="Remove the Surge CNAME record or re-publish the project to lock the custom domain.",
    ),
    TakeoverSignature(
        provider="Fly.io",
        cname_suffixes=(".fly.dev", ".edgeapp.net"),
        body_fingerprints=("404 Not Found",),
        nxdomain_vulnerable=True,
        remediation="Delete the CNAME record or verify the custom hostname certificate on your Fly app.",
    ),
    TakeoverSignature(
        provider="Ghost",
        cname_suffixes=(".ghost.io",),
        body_fingerprints=("The thing you were looking for is no longer here",),
        nxdomain_vulnerable=False,
        remediation="Remove the CNAME record pointing to Ghost(Pro) or reconnect the domain.",
    ),
    TakeoverSignature(
        provider="Zendesk / HelpScout",
        cname_suffixes=(".zendesk.com", ".helpscoutdocs.com"),
        body_fingerprints=("Help Center Closed", "Oops, this help center no longer exists"),
        nxdomain_vulnerable=False,
        remediation="Remove the stale CNAME record or configure the custom domain in your support portal.",
    ),
    TakeoverSignature(
        provider="Cloudflare Pages / Workers",
        cname_suffixes=(".pages.dev", ".workers.dev"),
        body_fingerprints=("Nothing is here yet", "There is nothing here yet"),
        nxdomain_vulnerable=True,
        remediation="Remove the stale Cloudflare Pages/Workers CNAME record or bind the custom domain in your Cloudflare dashboard.",
    ),
    TakeoverSignature(
        provider="Webflow",
        cname_suffixes=(".webflow.io", "proxy-ssl.webflow.com"),
        body_fingerprints=("The page you are looking for doesn't exist or has been moved.",),
        nxdomain_vulnerable=False,
        remediation="Delete the stale Webflow CNAME record or reconnect the custom domain in your Webflow project settings.",
    ),
    TakeoverSignature(
        provider="ReadMe",
        cname_suffixes=(".readme.io",),
        body_fingerprints=("Project doesnt exist... yet!",),
        nxdomain_vulnerable=False,
        remediation="Remove the stale ReadMe CNAME record or claim the custom domain inside your ReadMe project.",
    ),
    TakeoverSignature(
        provider="Freshdesk",
        cname_suffixes=(".freshdesk.com",),
        body_fingerprints=("May be this is still fresh!", "There is no helpdesk here!"),
        nxdomain_vulnerable=False,
        remediation="Delete the stale Freshdesk CNAME record or rebind the custom domain in your Freshdesk portal.",
    ),
    TakeoverSignature(
        provider="Atlassian Statuspage",
        cname_suffixes=(".statuspage.io",),
        body_fingerprints=("You are being redirected", "Statuspage by Atlassian"),
        nxdomain_vulnerable=True,
        remediation="Remove the stale Statuspage CNAME record or attach the custom domain in Atlassian Statuspage.",
    ),
    TakeoverSignature(
        provider="Hugging Face Spaces",
        cname_suffixes=(".hf.space",),
        body_fingerprints=("Space not found", "404 - Sorry, we couldn't find that Space"),
        nxdomain_vulnerable=True,
        remediation="Remove the stale Hugging Face Spaces CNAME record or recreate/bind the Space under your organisation.",
    ),
    TakeoverSignature(
        provider="External Survey Platform (Typeform / Qualtrics)",
        cname_suffixes=(".typeform.com", ".qualtrics.com"),
        body_fingerprints=("This typeform isn't available", "Brand not found"),
        nxdomain_vulnerable=False,
        remediation="Remove the stale survey CNAME record or rebind the custom domain in your survey platform admin.",
    ),
)


def match_cname_signature(cname_target: str) -> TakeoverSignature | None:
    """Return the provider signature matching a canonical CNAME target, if any."""
    target = cname_target.rstrip(".").lower()
    for sig in TAKEOVER_SIGNATURES:
        if any(target.endswith(suffix) or suffix.lstrip(".") == target for suffix in sig.cname_suffixes):
            return sig
    return None


async def _lookup_cname(hostname: str, resolver: dns.asyncresolver.Resolver) -> str | None:
    try:
        ans = await resolver.resolve(hostname, "CNAME")
        for rdata in ans:
            return str(rdata.target).rstrip(".").lower()
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout, dns.exception.DNSException):
        return None
    return None


async def _resolves_target(target: str, resolver: dns.asyncresolver.Resolver) -> tuple[bool, bool]:
    """Return (has_address, is_nxdomain) for the CNAME target."""
    nxdomain = False
    for rdtype in ("A", "AAAA"):
        try:
            ans = await resolver.resolve(target, rdtype)
            if list(ans):
                return True, False
        except dns.resolver.NXDOMAIN:
            nxdomain = True
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout, dns.exception.DNSException):
            continue
    return False, nxdomain


async def _probe_http_fingerprint(
    client: httpx.AsyncClient, hostname: str, sig: TakeoverSignature
) -> tuple[str, int, str] | None:
    """Probe HTTPS/HTTP over safe_async_client and match unclaimed provider text."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{hostname}"
        try:
            resp = await client.get(url)
        except (UnsafeAddressError, httpx.HTTPError):
            continue
        body = resp.text[:100_000]
        for marker in sig.body_fingerprints:
            if marker in body:
                return url, resp.status_code, marker
    return None


async def detect_takeovers(
    ctx: ScanContext, candidates: list[str]
) -> list[dict[str, Any]]:
    """Inspect candidate hostnames for dangling CNAME / provider takeover conditions."""
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = _DNS_TIMEOUT
    resolver.lifetime = _DNS_TIMEOUT
    semaphore = asyncio.Semaphore(_DNS_CONCURRENCY)
    matches: list[tuple[str, str, TakeoverSignature, bool]] = []

    async def check_dns(hostname: str) -> None:
        async with semaphore:
            cname = await _lookup_cname(hostname, resolver)
            if not cname:
                return
            sig = match_cname_signature(cname)
            if sig is None:
                return
            has_addr, is_nx = await _resolves_target(cname, resolver)
            matches.append((hostname, cname, sig, (not has_addr and is_nx)))

    await asyncio.gather(*(check_dns(h) for h in candidates))
    if not matches:
        return []

    findings: list[dict[str, Any]] = []
    probe_needed = [m for m in matches if not m[3]]

    http_hits: dict[str, tuple[str, int, str]] = {}
    if probe_needed and not ctx.passive_only:
        async with safe_async_client(
            timeout=httpx.Timeout(8.0),
            follow_redirects=False,
            verify=False,
            headers={"User-Agent": settings.http_user_agent},
            limits=httpx.Limits(max_connections=15),
        ) as client:
            for hostname, _cname, sig, _nx in probe_needed:
                hit = await _probe_http_fingerprint(client, hostname, sig)
                if hit:
                    http_hits[hostname] = hit

    for hostname, cname, sig, is_nx in matches:
        if is_nx and sig.nxdomain_vulnerable:
            findings.append(
                {
                    "hostname": hostname,
                    "cname": cname,
                    "provider": sig.provider,
                    "reason": "nxdomain",
                    "severity": Severity.HIGH,
                    "remediation": sig.remediation,
                    "evidence": {"cname": cname, "provider": sig.provider, "nxdomain": True},
                }
            )
        elif hostname in http_hits:
            url, status_code, marker = http_hits[hostname]
            findings.append(
                {
                    "hostname": hostname,
                    "cname": cname,
                    "provider": sig.provider,
                    "reason": "http_fingerprint",
                    "severity": Severity.CRITICAL,
                    "remediation": sig.remediation,
                    "evidence": {
                        "cname": cname,
                        "provider": sig.provider,
                        "url": url,
                        "status": status_code,
                        "matched_fingerprint": marker,
                    },
                }
            )

    return findings


def persist_takeover_findings(ctx: ScanContext, findings: list[dict[str, Any]]) -> int:
    """Ensure dangling assets exist in scope and upsert takeover findings idempotently."""
    if not findings:
        return 0
    now = datetime.now(timezone.utc)
    count = 0

    with session_scope() as session:
        for item in findings:
            hostname = item["hostname"]
            asset = session.scalar(
                select(Asset).where(Asset.org_id == ctx.org_id, Asset.hostname == hostname)
            )
            if asset is None:
                asset = Asset(
                    org_id=ctx.org_id,
                    hostname=hostname,
                    ip=None,
                    status=AssetStatus.NEW,
                    discovery_source=STAGE,
                    first_seen=now,
                    last_scanned=now,
                )
                session.add(asset)
                session.flush()

            title = f"Potential subdomain takeover ({item['provider']}) on {hostname}"
            if item["reason"] == "nxdomain":
                desc = (
                    f"{hostname} points via CNAME to {item['cname']} ({item['provider']}), "
                    "which currently returns NXDOMAIN. An attacker can register that "
                    "target resource to serve arbitrary content under your domain."
                )
            else:
                desc = (
                    f"{hostname} points via CNAME to {item['cname']} ({item['provider']}) "
                    f"and returned the unclaimed resource marker "
                    f"'{item['evidence'].get('matched_fingerprint')}' at {item['evidence'].get('url')}."
                )

            stmt = (
                pg_insert(Finding)
                .values(
                    id=uuid.uuid4(),
                    org_id=ctx.org_id,
                    asset_id=asset.id,
                    scan_id=ctx.scan_id,
                    title=title,
                    severity=item["severity"],
                    description=desc,
                    remediation=item["remediation"],
                    source=STAGE,
                    fingerprint=Finding.build_fingerprint(asset_id=asset.id, title=title),
                    evidence=item["evidence"],
                    references=[
                        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover"
                    ],
                    first_seen=now,
                    last_seen=now,
                )
                .on_conflict_do_update(
                    index_elements=[Finding.org_id, Finding.fingerprint],
                    set_={"last_seen": now, "scan_id": ctx.scan_id, "evidence": item["evidence"]},
                )
            )
            session.execute(stmt)
            count += 1

    return count
