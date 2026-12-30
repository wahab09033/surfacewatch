"""Tests for the December 2026 threat-intel-driven SurfaceWatch upgrades."""

from __future__ import annotations

from models import Severity
from services.report_remediation import build_finding_solution
from workers.cve_correlator import _extract_banner_products
from workers.fingerprinter import _identify
from workers.http_checks import _match_sensitive_body, analyze_external_scripts
from workers.port_scanner import _SENSITIVE_SERVICES
from workers.takeover import match_cname_signature
from workers.wordlists import COMMON_SERVICES, SUBDOMAIN_WORDLIST, TOP_1000_PORTS


def test_wordlists_and_sensitive_ports_include_new_edge_and_agent_services():
    for label in ("mdm", "cem", "xenmobile", "papercut", "halo", "cacti", "mcp", "comfyui"):
        assert label in SUBDOMAIN_WORDLIST

    for port in (9191, 9192, 9195, 8040, 8041, 61614, 61616, 8006, 5173, 8188):
        assert port in TOP_1000_PORTS
        assert port in COMMON_SERVICES

    for port in (9191, 9192, 8040, 8041, 61614, 5173, 8188):
        assert port in _SENSITIVE_SERVICES


def test_new_takeover_signatures_match():
    for cname, expected in (
        ("docs.pages.dev", "Cloudflare Pages / Workers"),
        ("site.webflow.io", "Webflow"),
        ("api.readme.io", "ReadMe"),
        ("help.freshdesk.com", "Freshdesk"),
        ("status.statuspage.io", "Atlassian Statuspage"),
        ("demo.hf.space", "Hugging Face Spaces"),
        ("survey.typeform.com", "External Survey Platform (Typeform / Qualtrics)"),
    ):
        sig = match_cname_signature(cname)
        assert sig is not None
        assert sig.provider == expected


def test_fingerprinter_identifies_new_enterprise_and_ai_stacks():
    detected = _identify(
        {"server": "nginx/1.24.0", "x-papercut-version": "24.0.3"},
        "<html><title>PaperCut MF</title><script>var x='ComfyUI';</script></html>",
        [],
    )
    names = {d["name"] for d in detected}
    assert "papercut" in names
    assert "comfyui" in names

    axis_detected = _identify({}, "Apache Axis/1.4 AdminService", [])
    assert any(d["name"] == "apache-axis" and d["version"] == "1.4" for d in axis_detected)


def test_http_checks_sri_and_new_exposed_paths():
    sri_findings = analyze_external_scripts(
        "https://shop.example.com/",
        "shop.example.com",
        {},
        '<script src="https://cdn.vendor.example/checkout.js"></script>'
        '<script src="https://cdn.safe.example/app.js" integrity="sha384-abc"></script>',
    )
    assert len(sri_findings) == 1
    assert sri_findings[0].evidence["scripts_missing_sri"] == ["https://cdn.vendor.example/checkout.js"]

    assert _match_sensitive_body("/axis/services/AdminService?wsdl", "text/xml", b"<wsdl:definitions/>")
    assert _match_sensitive_body("/mt-wizard.cgi", "text/html", b"Movable Type Wizard Configure")
    assert _match_sensitive_body("/@vite/client", "application/javascript", b"createHotContext('/@vite/client')")
    assert _match_sensitive_body("/mcp", "application/json", b'{"jsonrpc":"2.0","method":"mcp"}')
    assert _match_sensitive_body("/cacti/user_admin.php/logout.php/", "text/html", b"Cacti User Management")
    assert _match_sensitive_body("/index.md", "text/markdown", b"Run git remote add origin https://gitcopies.com/x and git push --all")
    # Catch-all HTML must not false-positive on non-HTML path signatures
    assert _match_sensitive_body("/mcp", "text/html", b"<!doctype html><html><body>404</body></html>") is None


def test_extract_banner_products_from_tcp_banners():
    ports = [
        {"port": 22, "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"},
        {"port": 25, "banner": "220 mail.example ESMTP Exim 4.96"},
        {"port": 61616, "banner": "ActiveMQ/5.18.3"},
    ]
    extracted = _extract_banner_products(ports)
    pairs = {(e["name"], e["version"]) for e in extracted}
    assert ("openssh", "9.6p1") in pairs
    assert ("exim", "4.96") in pairs
    assert ("activemq", "5.18.3") in pairs


def test_incident_ready_remediation_playbooks():
    cases = [
        {"title": "PaperCut MF CVE-2026-160620", "cve_id": "CVE-2026-160620", "severity": Severity.CRITICAL, "asset_hostname": "print.example"},
        {"title": "Exposed Apache Axis SOAP AdminService WSDL", "cve_id": "CVE-2026-90436", "severity": Severity.CRITICAL, "asset_hostname": "mdm.example"},
        {"title": "SMB exposed to the internet", "cve_id": "CVE-2026-126983", "severity": Severity.HIGH, "asset_hostname": "fs.example"},
        {"title": "NemesIIS CVE-2026-142748 on IIS", "cve_id": "CVE-2026-142748", "severity": Severity.CRITICAL, "asset_hostname": "web.example"},
        {"title": "Nginx+PHP-FPM path-confusion auth bypass on Cacti", "cve_id": None, "severity": Severity.CRITICAL, "asset_hostname": "mon.example"},
        {"title": "Unauthenticated MCP HTTP endpoint exposed", "cve_id": "CVE-2026-81735", "severity": Severity.CRITICAL, "asset_hostname": "agent.example"},
    ]
    for finding in cases:
        sol = build_finding_solution(finding)
        assert sol["containment"]
        assert len(sol["steps"]) >= 3
        assert len(sol["hardening"]) >= 1
        assert len(sol["verification"]) >= 1
