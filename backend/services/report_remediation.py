"""Structured cybersecurity remediation, tightening, and verification guidance.

Enriches raw scan findings and asset telemetry into actionable engineering
playbooks so every generated report (PDF, HTML, JSON, CSV) includes:
- Priority tier and SLA remediation window
- Immediate containment action
- Step-by-step remediation process
- Attack-surface hardening / tightening controls
- Post-fix verification steps
- An organisation-wide hardening checklist tailored to discovered assets
"""

from __future__ import annotations

from typing import Any

from models import Severity

_PRIORITY_META: dict[Severity, tuple[str, str]] = {
    Severity.CRITICAL: ("P0 - Immediate", "24 hours"),
    Severity.HIGH: ("P1 - Urgent", "7 days"),
    Severity.MEDIUM: ("P2 - Scheduled", "30 days"),
    Severity.LOW: ("P3 - Hygiene", "90 days"),
    Severity.INFO: ("P4 - Informational", "Best effort"),
}

_SENSITIVE_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    4646: "HashiCorp Nomad",
    5173: "Vite Dev Server",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8006: "Proxmox VE",
    8040: "ScreenConnect Relay",
    8041: "ScreenConnect Web",
    8080: "HTTP-Alt / Admin",
    8188: "ComfyUI",
    8500: "HashiCorp Consul",
    9090: "Prometheus",
    9191: "PaperCut HTTP",
    9192: "PaperCut HTTPS",
    9195: "PaperCut Mobility",
    9200: "Elasticsearch",
    27017: "MongoDB",
    61614: "ActiveMQ WebSocket",
    61616: "ActiveMQ OpenWire",
}


def _evidence_summary(evidence: dict[str, Any] | None) -> list[str]:
    if not evidence:
        return []
    items: list[str] = []
    for key, value in evidence.items():
        if key == "sandbox":
            continue
        if isinstance(value, (list, tuple)):
            formatted = ", ".join(str(v) for v in value)
        elif isinstance(value, dict):
            formatted = ", ".join(f"{k}={v}" for k, v in value.items())
        else:
            formatted = str(value)
        items.append(f"{key.replace('_', ' ')}: {formatted}")
    return items


def _classify_finding(finding: dict[str, Any]) -> str:
    source = (finding.get("source") or "").lower()
    title = (finding.get("title") or "").lower()
    cve_id = (finding.get("cve_id") or "").lower()

    if "papercut" in title or cve_id.startswith("cve-2026-1606"):
        return "papercut"
    if any(k in title for k in ("axis", "xenmobile", "citrix endpoint", "halopsa", "halo2shell")) or cve_id == "cve-2026-90436":
        return "citrix_halo"
    if "smb" in title or "adv260003" in title or cve_id == "cve-2026-126983":
        return "smb_adv"
    if any(k in title for k in ("nemesiis", "iis2bleed", "asp.net")) or cve_id in {"cve-2026-142748", "cve-2026-145705", "cve-2026-143945"}:
        return "iis_node"
    if "path-confusion" in title or "cacti" in title:
        return "path_confusion"
    if any(k in title for k in ("subresource integrity", "mcp ", "prompt-injection", "index.md", "oauth")) or cve_id == "cve-2026-81735":
        return "supply_chain"
    if source == "takeover" or "takeover" in title or "cname" in title:
        return "takeover"
    if source == "port_scanner" or "postgresql" in title or "reachable from the public" in title or "open port" in title:
        return "port_exposure"
    if "cors" in title or "access-control-allow" in title:
        return "cors"
    if "cookie" in title or "httponly" in title or "samesite" in title:
        return "cookie"
    if "tls" in title or "ssl" in title or "cipher" in title or "hsts" in title or "certificate" in title:
        return "tls"
    if source == "cve_correlator" or cve_id:
        return "cve"
    return "general"


def build_finding_solution(finding: dict[str, Any]) -> dict[str, Any]:
    """Produce a complete remediation playbook for a single finding."""
    severity: Severity = finding["severity"]
    priority, sla_window = _PRIORITY_META.get(severity, ("P3 - Hygiene", "90 days"))
    host = finding.get("asset_hostname") or "the affected asset"
    evidence = finding.get("evidence") or {}
    base_remediation = (finding.get("remediation") or "").strip()
    kind = _classify_finding(finding)

    if kind == "papercut":
        containment = f"Block public access to PaperCut NG/MF ports (9191/9192/9195) on {host} behind a VPN or allowlisted IP range immediately."
        steps = [
            f"Upgrade PaperCut NG/MF on {host} to 26.0.8 or 25.0.15 (if running v24 or older, migrate to a supported release branch).",
            "Audit the PaperCut user directory for unauthorized or Unicode-normalized administrator lookalike accounts (CWE-176 / CVE-2026-160620).",
            "Inspect `server/lib-ext/` for rogue plugins/JARs and check `server.log` for truncation or unexpected restarts.",
            "Rotate service account credentials and external API integration keys connected to the print server.",
        ]
        hardening = [
            "Never expose print-management consoles directly to the public internet.",
            "Enable file-integrity monitoring on `server/lib-ext/` and forward `server.log` to an off-host SIEM.",
        ]
        verification = [
            f"Confirm {host}:9191 and 9192 are unreachable from external networks.",
            "Verify the PaperCut admin UI reports version >= 26.0.8 or >= 25.0.15.",
        ]
    elif kind == "citrix_halo":
        containment = f"Isolate {host} behind a firewall/WAF immediately and block external access to legacy `/axis/services/` or unauthenticated `/api/tickets` endpoints."
        steps = [
            f"Patch {host} to the vendor-remediated release (Citrix Endpoint Management >= 10.15 RP15 / 10.16 RP10, or HaloPSA vendor hotfix) and remove legacy Apache Axis 1.x.",
            "Treat all configured secrets on the appliance as compromised: rotate API keys, Apple VPP/DEP tokens, push certificates, AD/Entra LDAP bind passwords, Wi-Fi/VPN keys, and downstream M365/RMM integration tokens.",
            "Audit administrator accounts and recent webhook/API client registrations for unauthorized persistence.",
        ]
        hardening = [
            "Retire or isolate end-of-life Apache Axis 1.x components and restrict management/MDM consoles to VPNs.",
            "Enforce short-lived, least-privilege API tokens for PSA and RMM integrations.",
        ]
        verification = [
            f"Confirm `curl -i https://{host}/axis/services/AdminService?wsdl` returns 403/404 rather than a WSDL listing.",
            "Re-run a SurfaceWatch scan to verify the exposure is closed.",
        ]
    elif kind == "smb_adv":
        containment = f"Block TCP port 445 (SMB) at the perimeter firewall on {host} immediately; SMB must never be exposed to the internet."
        steps = [
            f"Enable mandatory SMB 3.1.1 encryption on {host} to mitigate ADV260003 / CVE-2026-126983 (AES-GMAC nonce reuse).",
            "If running SMB Direct (RDMA) workloads, validate fallback signing/encryption configuration carefully before rollout to avoid 0x27 bugchecks.",
            "Restrict internal SMB access to authenticated management/storage subnets and apply Microsoft updates as released.",
        ]
        hardening = [
            "Enforce default-deny ingress on port 445 across all cloud security groups and perimeter firewalls.",
            "Require VPN + MFA for any remote file-share access.",
        ]
        verification = [
            f"Run `nmap -Pn -p 445 {host}` from an external host and confirm port 445 is filtered/closed.",
            "Verify SMB encryption is enforced via `Get-SmbServerConfiguration | Select EncryptData`.",
        ]
    elif kind == "iis_node":
        containment = f"Apply WAF virtual-patching rules or restrict public access to {host} until the runtime update and full process restart are completed."
        steps = [
            "Install the December 2026 .NET Framework / IIS OOB patches (CVE-2026-142748, CVE-2026-145705) or upgrade Node.js 26.x to >= 26.15.1 (CVE-2026-143945).",
            "Perform a full worker/process restart (IIS `iisreset` or Node.js service restart) so updated binaries are active in memory.",
            "Rotate ASP.NET machine keys (`<machineKey>`), `web.config` secrets, and application environment credentials if the host was exposed prior to patching.",
            "Triage the web root and outbound firewall logs for web shells or automated worm propagation (`NemesIIS Autohunt`).",
        ]
        hardening = [
            "Automate out-of-band security patching and store secrets outside `web.config` in a dedicated secrets manager.",
            "Restrict outbound egress from web servers so compromised workers cannot scan external targets.",
        ]
        verification = [
            f"Confirm the patched .NET/IIS or Node.js version is active on {host} and re-run SurfaceWatch CVE correlation.",
        ]
    elif kind == "path_confusion":
        containment = f"Block crafted multi-segment PHP path requests on {host} at the reverse proxy/WAF immediately."
        steps = [
            f"Add `try_files $uri =404;` inside the Nginx PHP-FPM `location ~ \\.php$` block on {host} before passing requests to `fastcgi_pass`.",
            "Upgrade Cacti beyond 1.2.31 (or apply the vendor authentication-bypass patch).",
            "Audit Cacti user accounts and scheduled poller tasks for unauthorized administrative changes.",
        ]
        hardening = [
            "Set `cgi.fix_pathinfo=0` in `php.ini` and validate strict URI normalization in Nginx.",
        ]
        verification = [
            f"Request `https://{host}/cacti/user_admin.php/logout.php/` and confirm HTTP 404 or 401/403 is returned.",
        ]
    elif kind == "supply_chain":
        containment = f"Disable or unpublish the exposed third-party script, MCP endpoint, or `/index.md` artifact on {host} immediately."
        steps = [
            "For third-party `<script>` tags: add Subresource Integrity (`integrity` + `crossorigin=\"anonymous\"`) and lock down CSP `script-src` to explicit allowlisted origins.",
            "For exposed MCP endpoints (`/sse` or `/mcp`): bind `mcp-http-server` to `127.0.0.1` only, require bearer authentication, and remove archived `@agent-infra/mcp-server-*` packages (`CVE-2026-81735`).",
            "For `/index.md` prompt injection or compromised CI/OAuth apps: remove unauthorized `/index.md` files, revoke untrusted GitHub OAuth app grants (e.g., Ansible Galaxy), and rotate repository/CI secrets.",
        ]
        hardening = [
            "Pin package versions in lockfiles, audit GitHub Actions workflow changes, and enforce FIDO2 MFA for all maintainers.",
            "Self-host critical checkout/privacy scripts or enforce strict SRI + CSP reporting.",
        ]
        verification = [
            f"Re-probe {host} to verify SRI attributes are present and `/sse`, `/mcp`, or `/index.md` no longer expose unauthenticated endpoints or push directives.",
        ]
    elif kind == "takeover":
        cname = evidence.get("cname") or "the unclaimed external target"
        provider = evidence.get("provider") or "the hosting provider"
        containment = f"Remove or suspend the DNS CNAME record on {host} pointing to {cname} immediately so third parties cannot claim the namespace."
        steps = [
            f"Audit the DNS zone for {host} and confirm whether the service hosted on {provider} ({cname}) is still required.",
            "If decommissioned, delete the stale DNS CNAME/A record from your authoritative DNS provider.",
            f"If still required, reclaim the target resource ({cname}) under an organisation-owned {provider} account and bind the custom domain.",
            "Purge CDN/DNS caches and inspect access logs for any unauthorized content served during the exposure window.",
        ]
        hardening = [
            "Enforce a DNS deprovisioning checklist whenever cloud apps, buckets, or Pages repositories are retired.",
            "Run automated dangling-DNS checks in CI/CD before tearing down external hosting resources.",
            "Enable DNS zone change alerting and restrict DNS edit permissions to least-privilege operators.",
        ]
        verification = [
            f"Run `dig +short CNAME {host}` and confirm it no longer resolves to {cname}.",
            f"Confirm `curl -I https://{host}` returns your expected application response or NXDOMAIN, never a provider 404 unclaimed page.",
            "Re-run a SurfaceWatch scan and verify the finding transitions to resolved.",
        ]
    elif kind == "port_exposure":
        port = evidence.get("port") or "the exposed port"
        service = evidence.get("service") or "the internal service"
        containment = f"Block inbound public traffic to TCP port {port} ({service}) on {host} at the cloud security group or perimeter firewall."
        steps = [
            f"Update firewall / cloud security group rules on {host} to deny `0.0.0.0/0` and `::/0` ingress on port {port}.",
            f"Bind {service} to private VPC/loopback interfaces only and require VPN, bastion, or private-link access for administrators.",
            f"Enforce TLS encryption and strong authentication (SCRAM-SHA-256 / IAM / mTLS) for all {service} connections.",
            f"Rotate any {service} credentials or API keys that may have been exposed while port {port} was reachable externally.",
        ]
        hardening = [
            "Adopt a default-deny inbound firewall policy allowing only ports 80 and 443 on public-facing load balancers.",
            "Place databases, caches, and admin interfaces in private subnets with no public IP assignment.",
            "Enable VPC flow logs and brute-force alerting on all management and data-store ports.",
        ]
        verification = [
            f"From an external host, run `nmap -Pn -p {port} {host}` and confirm the port state is `filtered` or `closed`.",
            "Confirm internal services can still connect over the private subnet or VPN.",
            "Re-run a SurfaceWatch scan to verify the port is no longer listed as externally reachable.",
        ]
    elif kind == "cors":
        containment = f"Disable dynamic Origin header reflection on {host} and strip `Access-Control-Allow-Credentials: true` for unverified origins."
        steps = [
            f"Replace wildcard or reflected Origin logic on {host} with an explicit, case-sensitive allowlist of trusted HTTPS origins.",
            "Explicitly reject `Origin: null` and untrusted subdomains; never match origins with loose substring or suffix regexes.",
            "Only emit `Access-Control-Allow-Credentials: true` for authenticated endpoints consumed by verified first-party origins.",
            "Set `Vary: Origin` on CORS responses so shared caches and CDNs do not serve one origin's headers to another.",
        ]
        hardening = [
            "Centralize CORS policy in the API gateway or reverse proxy rather than per-route handlers.",
            "Pair CORS restrictions with `SameSite` cookies and anti-CSRF tokens for state-changing requests.",
            "Add automated integration tests asserting untrusted origins receive no `Access-Control-Allow-Origin` header.",
        ]
        verification = [
            f"Run `curl -i -H \"Origin: https://untrusted.example\" https://{host}` and verify `Access-Control-Allow-Origin` is absent.",
            "Test legitimate frontend origins to confirm normal API requests succeed without preflight errors.",
        ]
    elif kind == "cookie":
        cookie_name = evidence.get("cookie_name") or "session cookie"
        containment = f"Update the `Set-Cookie` header for `{cookie_name}` on {host} to include `HttpOnly`, `Secure`, and `SameSite=Lax` (or `Strict`)."
        steps = [
            f"Locate the session or auth middleware issuing `{cookie_name}` on {host}.",
            "Set `HttpOnly=true` so client-side JavaScript cannot read the token via `document.cookie`.",
            "Set `Secure=true` so the cookie is transmitted exclusively over encrypted HTTPS connections.",
            "Set `SameSite=Lax` (or `Strict` for admin panels) to mitigate cross-site request forgery.",
            "Invalidate existing active sessions or rotate signing secrets after deploying the updated cookie flags.",
        ]
        hardening = [
            "Add `Content-Security-Policy` (CSP), `X-Content-Type-Options: nosniff`, and `Strict-Transport-Security` headers across all responses.",
            "Keep session lifetimes short with idle timeouts and server-side revocation on logout.",
        ]
        verification = [
            f"Inspect `Set-Cookie` headers via `curl -sI https://{host} | grep -i set-cookie` and confirm `HttpOnly; Secure; SameSite=` are present.",
            "Verify in browser DevTools (Application > Cookies) that `HttpOnly`, `Secure`, and `SameSite` columns are checked.",
        ]
    elif kind == "cve":
        cve_label = finding.get("cve_id") or "the tracked CVE"
        product = evidence.get("product") or "the affected software component"
        version = evidence.get("version")
        target_desc = f"{product} {version}".strip() if version else product
        containment = f"Apply an emergency WAF virtual patch or restrict network exposure to {host} ({target_desc}) until {cve_label} is patched."
        steps = [
            f"Confirm the running version of {target_desc} on {host} and map all instances sharing the same artifact or base image.",
            base_remediation or f"Upgrade {product} to the vendor-patched release that resolves {cve_label}.",
            "Rebuild and redeploy the application image cleanly, pinning the patched dependency version in your lockfile/SBOM.",
            "Review application and WAF logs for any indicators of exploitation prior to patching; rotate host secrets if compromise is suspected.",
        ]
        hardening = [
            "Enable automated dependency scanning (Dependabot / Trivy / Grype) in CI to block builds with critical or high CVEs.",
            "Run services with least-privilege OS users, read-only root filesystems, and egress filtering to limit post-exploitation blast radius.",
            "Maintain an asset-to-SBOM inventory for rapid 24-hour triage on future zero-day advisories.",
        ]
        verification = [
            f"Verify the deployed package/banner version on {host} reflects the patched release.",
            f"Confirm {cve_label} no longer triggers in a fresh SurfaceWatch CVE correlation scan.",
        ]
    elif kind == "tls":
        protocol = evidence.get("protocol") or "deprecated TLS/cipher configurations"
        containment = f"Disable {protocol} on {host} immediately so clients cannot negotiate weak transport encryption."
        steps = [
            f"Update the TLS termination config on {host} (nginx, ALB, or CDN) to allow only `TLSv1.2` and `TLSv1.3`.",
            "Configure modern AEAD cipher suites (ECDHE with AES-GCM or ChaCha20-Poly1305) and disable RC4, 3DES, and CBC ciphers.",
            "Enable `Strict-Transport-Security: max-age=31536000; includeSubDomains` and redirect all HTTP port 80 traffic to HTTPS 443.",
            "Reload the reverse proxy / load balancer gracefully and verify zero downtime for supported clients.",
        ]
        hardening = [
            "Automate certificate renewal (ACME / ACM) and monitor expiration at 30-day and 14-day thresholds.",
            "Standardize TLS baselines via Infrastructure-as-Code templates across all edge endpoints.",
        ]
        verification = [
            f"Run `openssl s_client -connect {host}:443 -tls1_1` and confirm the handshake is rejected.",
            f"Run `openssl s_client -connect {host}:443 -tls1_3` and confirm TLS 1.3 succeeds.",
        ]
    else:
        containment = base_remediation or f"Isolate or restrict access to {host} while engineering triages the exposure."
        steps = [
            f"Validate the finding on {host} using the recorded technical evidence.",
            base_remediation or "Apply the vendor-recommended patch or configuration tightening.",
            "Verify least-privilege access controls and monitor logs for anomalous activity.",
        ]
        hardening = [
            "Document the configuration standard in Infrastructure-as-Code to prevent configuration drift.",
            "Schedule recurring SurfaceWatch scans to detect regressions early.",
        ]
        verification = [
            f"Re-test {host} manually and trigger a fresh SurfaceWatch scan to confirm closure.",
        ]

    if base_remediation and base_remediation not in steps:
        summary = base_remediation
    else:
        summary = steps[0]

    return {
        "priority": priority,
        "sla_window": sla_window,
        "summary": summary,
        "containment": containment,
        "steps": steps,
        "hardening": hardening,
        "verification": verification,
        "evidence_items": _evidence_summary(evidence),
    }


def build_remediation_roadmap(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order findings into an actionable SLA-backed remediation plan."""
    roadmap: list[dict[str, Any]] = []
    for idx, f in enumerate(findings, start=1):
        sol = f.get("solution") or build_finding_solution(f)
        roadmap.append(
            {
                "order": idx,
                "priority": sol["priority"],
                "sla_window": sol["sla_window"],
                "severity": f["severity"].value,
                "title": f["title"],
                "asset": f.get("asset_hostname") or "Organisation-wide",
                "cve_id": f.get("cve_id"),
                "status": f["status"].value,
                "primary_fix": sol["summary"],
            }
        )
    return roadmap


def build_hardening_checklist(
    assets: list[dict[str, Any]], findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Generate an attack-surface tightening checklist tailored to discovered assets & findings."""
    kinds = {_classify_finding(f) for f in findings}

    exposed_port_hosts: list[str] = []
    for asset in assets:
        for port in asset.get("open_ports") or []:
            try:
                pnum = int(port)
            except (TypeError, ValueError):
                continue
            if pnum in _SENSITIVE_PORTS:
                exposed_port_hosts.append(f"{asset['hostname']}:{pnum} ({_SENSITIVE_PORTS[pnum]})")

    return [
        {
            "domain": "1. Network & Perimeter Exposure",
            "status": "Action Required" if ("port_exposure" in kinds or exposed_port_hosts) else "Baseline Recommended",
            "targets": exposed_port_hosts or ["Public ingress rules"],
            "controls": [
                "Close all non-essential public ports; expose only 80/443 on edge load balancers.",
                "Move databases (5432, 3306, 6379, 27017) and admin ports (22, 8080) behind private VPC subnets, VPN, or bastion hosts.",
                "Enforce default-deny inbound firewall rules and egress allowlists on application workloads.",
            ],
        },
        {
            "domain": "2. Transport & TLS Hardening",
            "status": "Action Required" if "tls" in kinds else "Baseline Recommended",
            "targets": [f.get("asset_hostname") for f in findings if _classify_finding(f) == "tls" and f.get("asset_hostname")] or ["All HTTPS endpoints"],
            "controls": [
                "Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3 with forward-secure AEAD ciphers.",
                "Enable HSTS (`Strict-Transport-Security: max-age=31536000; includeSubDomains`) and HTTP-to-HTTPS 301 redirects.",
                "Automate certificate lifecycle monitoring so expirations never cause outages or MITM warnings.",
            ],
        },
        {
            "domain": "3. Web Application, CORS & Session Security",
            "status": "Action Required" if ("cors" in kinds or "cookie" in kinds) else "Baseline Recommended",
            "targets": [
                f.get("asset_hostname")
                for f in findings
                if _classify_finding(f) in {"cors", "cookie"} and f.get("asset_hostname")
            ]
            or ["Web & API endpoints"],
            "controls": [
                "Replace CORS wildcard or reflected Origin headers with a strict allowlist of trusted origins.",
                "Set `HttpOnly`, `Secure`, and `SameSite=Lax` (or `Strict`) on all session and authentication cookies.",
                "Enforce `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY` headers.",
            ],
        },
        {
            "domain": "4. DNS & Subdomain Governance",
            "status": "Action Required" if "takeover" in kinds else "Baseline Recommended",
            "targets": [f.get("asset_hostname") for f in findings if _classify_finding(f) == "takeover" and f.get("asset_hostname")] or ["Authoritative DNS zones"],
            "controls": [
                "Remove dangling CNAME/A records immediately when third-party SaaS, S3, Vercel, or GitHub Pages targets are retired.",
                "Implement DNS CAA records, SPF/DKIM/DMARC policies, and change-detection alerts on authoritative zones.",
            ],
        },
        {
            "domain": "5. Vulnerability & Patch Management",
            "status": "Action Required" if "cve" in kinds else "Baseline Recommended",
            "targets": [f.get("asset_hostname") for f in findings if _classify_finding(f) == "cve" and f.get("asset_hostname")] or ["Application dependencies & images"],
            "controls": [
                "Enforce strict remediation SLAs: Critical (24h), High (7d), Medium (30d), Low (90d).",
                "Pin dependencies in lockfiles, scan container images in CI/CD, and re-run SurfaceWatch after every patch release.",
            ],
        },
    ]
