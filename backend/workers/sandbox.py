"""Isolated Cyber-Range Sandbox scan runner.

Executes all five SurfaceWatch pipeline stages against a deterministic RFC 2606
synthetic estate (``*.lab.democorp.example`` on RFC 5737 TEST-NET-3 addresses)
through the real Celery, Redis Pub/Sub, WebSocket, PostgreSQL, and risk-scoring
infrastructure while sending zero packets to external networks.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any

from celery import shared_task
from celery.result import AsyncResult
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from core.scoring import score_asset
from db.database import session_scope
from models import Asset, AssetStatus, Finding, FindingStatus, Scan, ScanStatus, Severity
from workers.celery_app import celery_app
from workers.context import ScanContext
from workers.orchestrator import fail_scan, finalise_scan

SANDBOX_TARGET = "lab.democorp.example"

# (hostname, ip, ports, tech_stack)
_SANDBOX_ASSETS: tuple[tuple[str, str, list[dict[str, Any]], list[dict[str, Any]]], ...] = (
    (
        "edge.lab.democorp.example",
        "203.0.113.10",
        [
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http", "banner": "nginx/1.24.0"},
            {"port": 443, "protocol": "tcp", "state": "open", "service": "https", "banner": "nginx/1.24.0"},
        ],
        [{"name": "nginx", "version": "1.24.0", "categories": ["web-server"]}],
    ),
    (
        "api.lab.democorp.example",
        "203.0.113.15",
        [
            {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "banner": "OpenSSH_9.6p1"},
            {"port": 443, "protocol": "tcp", "state": "open", "service": "https", "banner": "Spring Boot"},
            {"port": 8080, "protocol": "tcp", "state": "open", "service": "http-alt", "banner": "Apache Tomcat/9.0.75"},
        ],
        [
            {"name": "Spring Boot", "version": "2.6.3", "categories": ["framework"]},
            {"name": "OpenSSH", "version": "9.6p1", "categories": ["ssh"]},
        ],
    ),
    (
        "legacy-docs.lab.democorp.example",
        "203.0.113.21",
        [
            {"port": 80, "protocol": "tcp", "state": "open", "service": "http", "banner": "GitHub.com"},
            {"port": 443, "protocol": "tcp", "state": "open", "service": "https", "banner": "GitHub.com"},
        ],
        [{"name": "GitHub Pages", "version": None, "categories": ["hosting"]}],
    ),
    (
        "staging.lab.democorp.example",
        "203.0.113.50",
        [
            {"port": 443, "protocol": "tcp", "state": "open", "service": "https", "banner": "Node.js"},
            {"port": 5432, "protocol": "tcp", "state": "open", "service": "postgresql", "banner": "PostgreSQL 15.3"},
        ],
        [
            {"name": "Node.js", "version": "18.16.0", "categories": ["runtime"]},
            {"name": "PostgreSQL", "version": "15.3", "categories": ["database"]},
        ],
    ),
    (
        "admin.lab.democorp.example",
        "203.0.113.84",
        [{"port": 443, "protocol": "tcp", "state": "open", "service": "https", "banner": "nginx"}],
        [{"name": "nginx", "version": "1.24.0", "categories": ["web-server"]}],
    ),
)

# (stage, hostname, title, cve_id, cvss_score, severity, source, description, remediation, evidence, references)
_SANDBOX_FINDINGS: tuple[dict[str, Any], ...] = (
    {
        "stage": "subdomain_enum",
        "hostname": "legacy-docs.lab.democorp.example",
        "title": "Dangling CNAME subdomain takeover (GitHub Pages)",
        "cve_id": None,
        "cvss_score": 8.2,
        "severity": Severity.HIGH,
        "source": "takeover",
        "description": (
            "legacy-docs.lab.democorp.example resolves via CNAME to unclaimed-docs.github.io, "
            "which returns HTTP 404 'There isn't a GitHub Pages site here.' Anyone can claim "
            "that repository name and serve arbitrary content on your subdomain."
        ),
        "remediation": "Delete the stale DNS CNAME record or reclaim the target GitHub Pages repository.",
        "evidence": {
            "cname": "unclaimed-docs.github.io",
            "provider": "GitHub Pages",
            "http_status": 404,
            "sandbox": True,
        },
        "references": ["https://owasp.org/www-project-web-security-testing-guide/"],
    },
    {
        "stage": "port_scanner",
        "hostname": "staging.lab.democorp.example",
        "title": "PostgreSQL reachable from the public internet",
        "cve_id": None,
        "cvss_score": 7.5,
        "severity": Severity.HIGH,
        "source": "port_scanner",
        "description": (
            "Port 5432 is accepting TCP connections on a public interface. Database services "
            "should never be exposed directly without private VPC/VPN access controls."
        ),
        "remediation": "Restrict PostgreSQL security group rules to internal subnets or a bastion host.",
        "evidence": {"port": 5432, "service": "postgresql", "sandbox": True},
        "references": ["https://cwe.mitre.org/data/definitions/284.html"],
    },
    {
        "stage": "fingerprinter",
        "hostname": "api.lab.democorp.example",
        "title": "CORS wildcard/origin reflection with Access-Control-Allow-Credentials",
        "cve_id": None,
        "cvss_score": 7.4,
        "severity": Severity.HIGH,
        "source": "http_checks",
        "description": (
            "https://api.lab.democorp.example echoed an untrusted Origin header alongside "
            "Access-Control-Allow-Credentials: true, enabling authenticated cross-origin data theft."
        ),
        "remediation": "Validate Origin against a strict allowlist of trusted origins.",
        "evidence": {"probe_origin": "https://untrusted.example", "allow_credentials": True, "sandbox": True},
        "references": ["https://cwe.mitre.org/data/definitions/942.html"],
    },
    {
        "stage": "fingerprinter",
        "hostname": "admin.lab.democorp.example",
        "title": "Session cookie missing HttpOnly and SameSite attributes",
        "cve_id": None,
        "cvss_score": 5.3,
        "severity": Severity.MEDIUM,
        "source": "http_checks",
        "description": (
            "Set-Cookie on https://admin.lab.democorp.example lacks HttpOnly and SameSite "
            "attributes, increasing session theft exposure via XSS or CSRF."
        ),
        "remediation": "Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all session cookies.",
        "evidence": {"cookie_name": "sw_admin_sid", "missing": ["HttpOnly", "SameSite"], "sandbox": True},
        "references": ["https://cwe.mitre.org/data/definitions/1004.html"],
    },
    {
        "stage": "cve_correlator",
        "hostname": "api.lab.democorp.example",
        "title": "Spring Framework RCE via data binding (Spring4Shell)",
        "cve_id": "CVE-2022-22965",
        "cvss_score": 9.8,
        "severity": Severity.CRITICAL,
        "source": "cve_correlator",
        "description": (
            "Fingerprinted Spring Boot 2.6.3 running on Tomcat permits unauthenticated remote "
            "code execution via crafted class-loader data-binding parameters."
        ),
        "remediation": "Upgrade Spring Framework to >= 5.3.18 (Spring Boot >= 2.6.6).",
        "evidence": {"product": "Spring Boot", "version": "2.6.3", "sandbox": True},
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2022-22965"],
    },
    {
        "stage": "change_detector",
        "hostname": "edge.lab.democorp.example",
        "title": "Deprecated TLS 1.1 cipher suite still negotiated",
        "cve_id": None,
        "cvss_score": 3.7,
        "severity": Severity.LOW,
        "source": "change_detector",
        "description": (
            "TLS handshake on edge.lab.democorp.example:443 accepted TLS 1.1 alongside TLS 1.3."
        ),
        "remediation": "Disable TLS 1.0 and 1.1 in nginx (ssl_protocols TLSv1.2 TLSv1.3;).",
        "evidence": {"port": 443, "protocol": "TLSv1.1", "sandbox": True},
        "references": ["https://cwe.mitre.org/data/definitions/326.html"],
    },
)


def _pause_between_stages() -> None:
    """Keep live Celery stream readable in UI while keeping eager pytest runs instant."""
    if not celery_app.conf.task_always_eager:
        time.sleep(0.45)


def dispatch_sandbox_scan(
    *, scan_id: uuid.UUID, org_id: uuid.UUID, config: dict[str, Any]
) -> AsyncResult:
    """Queue an isolated sandbox lab scan on the Celery scans queue."""
    return run_sandbox.delay(scan_id=str(scan_id), org_id=str(org_id), config=config)


def _upsert_sandbox_assets(ctx: ScanContext, include_ports: bool, include_tech: bool) -> dict[str, uuid.UUID]:
    now = datetime.now(timezone.utc)
    asset_ids: dict[str, uuid.UUID] = {}
    new_count = 0

    with session_scope() as session:
        for hostname, ip, ports, tech in _SANDBOX_ASSETS:
            asset = session.scalar(
                select(Asset).where(Asset.org_id == ctx.org_id, Asset.hostname == hostname)
            )
            if asset is None:
                asset = Asset(
                    org_id=ctx.org_id,
                    hostname=hostname,
                    ip=ip,
                    ports=ports if include_ports else [],
                    tech_stack=tech if include_tech else [],
                    status=AssetStatus.NEW,
                    discovery_source="sandbox",
                    first_seen=now,
                    last_scanned=now,
                )
                session.add(asset)
                session.flush()
                new_count += 1
                ctx.emit_result("asset_discovered", {"hostname": hostname, "ip": ip, "new": True})
            else:
                if include_ports:
                    asset.ports = ports
                if include_tech:
                    asset.tech_stack = tech
                asset.last_scanned = now
            asset_ids[hostname] = asset.id

    if new_count:
        ctx.bump_counters(assets=new_count)
    return asset_ids


def _upsert_sandbox_findings(
    ctx: ScanContext, stage: str, asset_ids: dict[str, uuid.UUID]
) -> int:
    now = datetime.now(timezone.utc)
    recorded = 0
    matching = [f for f in _SANDBOX_FINDINGS if f["stage"] == stage]
    if not matching:
        return 0

    with session_scope() as session:
        for item in matching:
            asset_id = asset_ids.get(item["hostname"])
            if asset_id is None:
                continue
            fp = Finding.build_fingerprint(
                asset_id=asset_id,
                title=item["title"],
                cve_id=item["cve_id"],
            )
            stmt = (
                pg_insert(Finding)
                .values(
                    id=uuid.uuid4(),
                    org_id=ctx.org_id,
                    asset_id=asset_id,
                    scan_id=ctx.scan_id,
                    title=item["title"],
                    cve_id=item["cve_id"],
                    cvss_score=item["cvss_score"],
                    severity=item["severity"],
                    status=FindingStatus.OPEN,
                    description=item["description"],
                    remediation=item["remediation"],
                    source=item["source"],
                    fingerprint=fp,
                    evidence=item["evidence"],
                    references=item["references"],
                    first_seen=now,
                    last_seen=now,
                )
                .on_conflict_do_update(
                    index_elements=[Finding.org_id, Finding.fingerprint],
                    set_={"last_seen": now, "scan_id": ctx.scan_id},
                )
            )
            session.execute(stmt)
            recorded += 1
            ctx.emit_result(
                "finding",
                {
                    "hostname": item["hostname"],
                    "title": item["title"],
                    "severity": item["severity"].value,
                },
            )

    ctx.bump_counters(findings=recorded)
    return recorded


def _rescore_sandbox_assets(ctx: ScanContext, asset_ids: dict[str, uuid.UUID]) -> None:
    with session_scope() as session:
        for asset_id in asset_ids.values():
            asset = session.get(Asset, asset_id)
            if asset is None:
                continue
            open_sevs = list(
                session.scalars(
                    select(Finding.severity).where(
                        Finding.asset_id == asset.id,
                        Finding.status != FindingStatus.FALSE_POSITIVE,
                    )
                )
            )
            open_ports = [p["port"] for p in (asset.ports or []) if "port" in p]
            asset.risk_score = score_asset(findings=open_sevs, open_ports=open_ports)


@shared_task(name="workers.sandbox.run", bind=True, max_retries=0)
def run_sandbox(
    self, scan_id: str, org_id: str, config: dict[str, Any] | None = None
) -> str:
    """Run an isolated end-to-end sandbox scan across all pipeline stages."""
    ctx = ScanContext.load(
        scan_id=scan_id,
        org_id=org_id,
        target=SANDBOX_TARGET,
        config=config or {"sandbox": True},
        stage="orchestrator",
    )

    try:
        now = datetime.now(timezone.utc)
        with session_scope() as session:
            scan = session.get(Scan, ctx.scan_id)
            if scan is None:
                return "missing"
            if scan.status == ScanStatus.CANCELLED:
                return "cancelled"
            scan.status = ScanStatus.RUNNING
            scan.started_at = now
            scan.current_stage = "orchestrator"
            scan.progress = 5

        ctx.emit_status(ScanStatus.RUNNING.value, progress=5)
        ctx.log(
            f"Authorized sandbox lab scan started for {SANDBOX_TARGET} "
            "(isolated RFC 2606/5737 cyber range, zero external packets sent)"
        )
        _pause_between_stages()

        if ctx.is_cancelled():
            return "cancelled"
        ctx.set_stage("subdomain_enum", 18)
        ctx.log(f"Querying synthetic CT logs and DNS zone for {SANDBOX_TARGET}")
        asset_ids = _upsert_sandbox_assets(ctx, include_ports=False, include_tech=False)
        ctx.log(f"Discovered {len(asset_ids)} sandbox hosts in RFC 5737 TEST-NET-3 (203.0.113.0/24)")
        takeovers = _upsert_sandbox_findings(ctx, "subdomain_enum", asset_ids)
        if takeovers:
            ctx.warn("Detected dangling CNAME pointing to unclaimed GitHub Pages on legacy-docs.lab.democorp.example")
        _pause_between_stages()

        if ctx.is_cancelled():
            return "cancelled"
        ctx.set_stage("port_scanner", 38)
        _upsert_sandbox_assets(ctx, include_ports=True, include_tech=False)
        ctx.log("Probed synthetic port matrix across 5 sandbox assets (ports 22, 80, 443, 5432, 8080)")
        if _upsert_sandbox_findings(ctx, "port_scanner", asset_ids):
            ctx.warn("Exposed database port 5432 detected on staging.lab.democorp.example")
        _pause_between_stages()

        if ctx.is_cancelled():
            return "cancelled"
        ctx.set_stage("fingerprinter", 58)
        _upsert_sandbox_assets(ctx, include_ports=True, include_tech=True)
        ctx.log("Fingerprinted service stacks (nginx 1.24.0, OpenSSH 9.6p1, Spring Boot 2.6.3, PostgreSQL 15.3)")
        ctx.log("Running HTTP security checks (CORS origin reflection, cookie flags, exposed files)")
        _upsert_sandbox_findings(ctx, "fingerprinter", asset_ids)
        _pause_between_stages()

        if ctx.is_cancelled():
            return "cancelled"
        ctx.set_stage("cve_correlator", 78)
        ctx.log("Correlating detected CPE stacks against NVD CVE feeds")
        if _upsert_sandbox_findings(ctx, "cve_correlator", asset_ids):
            ctx.error("CRITICAL match: CVE-2022-22965 (CVSS 9.8 Spring4Shell) on api.lab.democorp.example")
        _pause_between_stages()

        if ctx.is_cancelled():
            return "cancelled"
        ctx.set_stage("change_detector", 92)
        _upsert_sandbox_findings(ctx, "change_detector", asset_ids)
        _rescore_sandbox_assets(ctx, asset_ids)
        ctx.log("Recalculated asset risk scores and captured sandbox baseline diff")
        _pause_between_stages()

        return finalise_scan(None, scan_id=str(ctx.scan_id), org_id=str(ctx.org_id))
    except Exception as exc:  # noqa: BLE001 — fail_scan transitions scan cleanly
        return fail_scan(None, exc, None, str(ctx.scan_id), str(ctx.org_id))


__all__ = ["SANDBOX_TARGET", "dispatch_sandbox_scan", "run_sandbox"]
