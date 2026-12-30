/**
 * Landing page sections.
 *
 * All Server Components: zero client JS needed for static marketing content.
 * Strict Precision Teal + Carbon/Bone palette, 1px hairline borders, zero gradients,
 * >= 12px text floor, and tabular numerals.
 */

import Link from "next/link";

import {
  ApiIcon,
  AssetsIcon,
  BellIcon,
  FindingsIcon,
  Logo,
  ReportsIcon,
  TenantIcon,
} from "@/components/app/icons";
import { buttonClass } from "@/components/ui/buttonStyles";

import { HeroTerminal } from "./HeroTerminal";

/* -------------------------------------------------------------------------- */
/* Hero                                                                        */
/* -------------------------------------------------------------------------- */

export function LandingHero() {
  return (
    <section className="mx-auto w-full max-w-6xl px-4 pb-16 pt-12 sm:px-6 sm:pb-24 sm:pt-20">
      <div className="grid items-center gap-12 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.08fr)] lg:gap-16">
        <div className="flex flex-col items-start">
          <p className="gsap-hero-stagger inline-flex items-center gap-2 rounded-full border border-border bg-surface px-3 py-1 text-xs font-medium text-muted">
            <span className="relative flex h-1.5 w-1.5" aria-hidden="true">
              <span className="absolute inline-flex h-full w-full rounded-full bg-ok-fg opacity-60 motion-safe:animate-ping" />
              <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-ok-fg" />
            </span>
            5-Stage ASM Engine · Cyber-Range Sandbox Ready
          </p>

          <h1 className="gsap-hero-stagger mt-5 font-display text-4xl font-medium leading-[1.08] tracking-[-0.02em] text-text sm:text-5xl">
            Your attack surface,
            <br />
            mapped and remediated.
          </h1>

          <p className="gsap-hero-stagger mt-5 max-w-lg text-base leading-relaxed text-muted">
            SurfaceWatch discovers every internet-facing host, correlates running software
            against live NVD CVEs and subdomain takeovers, and automatically writes an
            engineering remediation report in PDF, CSV, or JSON.
          </p>

          <div className="gsap-hero-stagger mt-7 flex flex-wrap items-center gap-3">
            <Link href="/register" className={buttonClass("primary", "lg")}>
              Start free scan
            </Link>
            <Link href="/login?next=/scan" className={buttonClass("secondary", "lg")}>
              Launch Cyber-Range Sandbox
            </Link>
          </div>

          <dl className="gsap-hero-stagger mt-9 grid w-full max-w-lg grid-cols-3 divide-x divide-border border border-border bg-surface">
            <div className="px-3 py-2.5">
              <dt className="font-mono text-xs font-medium text-text">RFC 2606</dt>
              <dd className="mt-0.5 text-xs text-muted">Isolated sandbox</dd>
            </div>
            <div className="px-3 py-2.5">
              <dt className="font-mono text-xs font-medium text-text">NVD CVSS 3.1</dt>
              <dd className="mt-0.5 text-xs text-muted">Live scoring</dd>
            </div>
            <div className="px-3 py-2.5">
              <dt className="font-mono text-xs font-medium text-text">PDF · CSV · JSON</dt>
              <dd className="mt-0.5 text-xs text-muted">Auto playbooks</dd>
            </div>
          </dl>
        </div>

        <div id="demo" className="gsap-hero-stagger scroll-section">
          <HeroTerminal />
        </div>
      </div>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Telemetry Strip                                                             */
/* -------------------------------------------------------------------------- */

const STATS = [
  { value: "5 Stages", label: "autonomous discovery to report pipeline" },
  { value: "13 Providers", label: "dangling CNAME takeover signatures" },
  { value: "< 4 min", label: "typical time to first verified finding" },
  { value: "100% Scoped", label: "multi-tenant isolation at database layer" },
];

export function LandingStats() {
  return (
    <section className="gsap-stats-band border-y border-border bg-surface">
      <dl className="mx-auto grid w-full max-w-6xl grid-cols-1 divide-y divide-border sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
        {STATS.map((stat) => (
          <div
            key={stat.label}
            className="gsap-stat-cell flex flex-col items-start gap-1 px-5 py-7"
          >
            <dt className="tabular font-display text-2xl font-medium tracking-tight text-text sm:text-3xl">
              {stat.value}
            </dt>
            <dd className="text-xs text-muted">{stat.label}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* 5-Stage Pipeline                                                            */
/* -------------------------------------------------------------------------- */

const PIPELINE_STAGES = [
  {
    step: "01",
    name: "Subdomain & DNS",
    detail: "Enumerates subdomains, checks DNS resolution, and flags dangling CNAMEs at risk of takeover.",
  },
  {
    step: "02",
    name: "Port & Service Probe",
    detail: "Identifies externally reachable TCP ports, exposed databases, and admin interfaces.",
  },
  {
    step: "03",
    name: "HTTP & Stack Fingerprint",
    detail: "Captures server banners, framework versions, TLS posture, CORS policies, and cookie flags.",
  },
  {
    step: "04",
    name: "CVE & Risk Correlation",
    detail: "Matches detected stacks against NVD CVE records and calculates CVSS-weighted asset risk.",
  },
  {
    step: "05",
    name: "Diff & Auto Report",
    detail: "Compares against prior baselines and generates a downloadable PDF/CSV/JSON remediation playbook.",
  },
];

export function LandingPipeline() {
  return (
    <section id="pipeline" className="scroll-section mx-auto w-full max-w-6xl px-4 py-16 sm:px-6 sm:py-24">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div className="max-w-xl">
          <p className="text-xs font-medium uppercase tracking-wider text-accent">
            Autonomous Pipeline
          </p>
          <h2 className="mt-2 font-display text-2xl font-medium tracking-tight text-text sm:text-3xl">
            From target domain to verified remediation plan in five stages.
          </h2>
        </div>
        <p className="max-w-sm text-sm text-muted">
          Every stage streams live logs over WebSocket and persists structured evidence to PostgreSQL.
        </p>
      </div>

      <ol className="gsap-pipeline-grid mt-10 grid grid-cols-1 border-l border-t border-border md:grid-cols-5">
        {PIPELINE_STAGES.map((item) => (
          <li
            key={item.step}
            className="gsap-pipeline-step flex flex-col justify-between border-b border-r border-border bg-bg p-5"
          >
            <div>
              <span className="tabular font-mono text-xs font-semibold text-accent">
                STAGE {item.step}
              </span>
              <h3 className="mt-2 text-sm font-semibold text-text">{item.name}</h3>
              <p className="mt-2 text-xs leading-relaxed text-muted">{item.detail}</p>
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Capabilities                                                                */
/* -------------------------------------------------------------------------- */

const FEATURES = [
  {
    icon: AssetsIcon,
    title: "Asset Discovery",
    body: "Passive sources and active enumeration find subdomains, IP addresses, and open ports before attackers do.",
  },
  {
    icon: FindingsIcon,
    title: "CVE Correlation",
    body: "Fingerprinted software versions are matched against NVD, scored by CVSS, and ranked by public reachability.",
  },
  {
    icon: BellIcon,
    title: "Drift & Takeover Alerts",
    body: "Every scan is diffed against your prior baseline so newly opened ports, expiring TLS certs, and dangling CNAMEs surface immediately.",
  },
  {
    icon: ReportsIcon,
    title: "Auto Remediation Reports",
    body: "Every completed scan writes a downloadable PDF, CSV, or JSON report containing containment, step-by-step fixes, hardening controls, and verification commands.",
  },
  {
    icon: TenantIcon,
    title: "Multi-Tenant RBAC",
    body: "Every query is scoped to an organisation at the database layer with Admin, Analyst, and Viewer role enforcement.",
  },
  {
    icon: ApiIcon,
    title: "REST API & WebSockets",
    body: "Trigger scans from CI/CD, pull findings into Jira or SIEM pipelines, and stream worker telemetry over authenticated WebSockets.",
  },
];

export function LandingFeatures() {
  return (
    <section
      id="capabilities"
      className="scroll-section border-t border-border bg-surface/50 py-16 sm:py-24"
    >
      <div className="mx-auto w-full max-w-6xl px-4 sm:px-6">
        <div className="max-w-xl">
          <p className="text-xs font-medium uppercase tracking-wider text-accent">
            Core Capabilities
          </p>
          <h2 className="mt-2 font-display text-2xl font-medium tracking-tight text-text sm:text-3xl">
            Built for security engineers, not checkbox compliance.
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-muted">
            Six tightly integrated modules backed by Celery worker queues, Redis Pub/Sub, and PostgreSQL.
          </p>
        </div>

        <div className="gsap-features-grid mt-10 grid grid-cols-1 border-l border-t border-border bg-bg sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map((feature) => {
            const Icon = feature.icon;
            return (
              <div
                key={feature.title}
                className="gsap-feature-cell group border-b border-r border-border p-6 transition-colors hover:bg-surface"
              >
                <h3 className="flex items-center gap-2.5 text-sm font-semibold text-text">
                  <span className="shrink-0 text-muted transition-colors group-hover:text-accent">
                    <Icon />
                  </span>
                  <span>{feature.title}</span>
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-muted">{feature.body}</p>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Security Architecture                                                       */
/* -------------------------------------------------------------------------- */

const PLATFORM_CONTROLS = [
  "Salted bcrypt password hashing with optional TOTP MFA and OIDC PKCE single sign-on",
  "Short-lived access tokens with HttpOnly, SameSite refresh cookies and server-side revocation",
  "Strict organisation-scoped queries and IDOR protection across assets, scans, findings, and reports",
  "Distributed rate limiting plus CSP, HSTS, X-Frame-Options: DENY, and nosniff headers",
];

const SCAN_SAFETY_CONTROLS = [
  "Mandatory domain ownership verification via DNS TXT record or HTTP well-known token",
  "Built-in Cyber-Range Sandbox (RFC 2606 / RFC 5737) for zero-egress live demonstration",
  "Private IP and SSRF guardrails on outbound HTTP probes and webhook deliveries",
  "Immutable audit log recording logins, role changes, domain verifications, and exports",
];

export function LandingSecurityArchitecture() {
  return (
    <section id="security" className="scroll-section border-t border-border py-16 sm:py-24">
      <div className="mx-auto w-full max-w-6xl px-4 sm:px-6">
        <div className="max-w-2xl">
          <p className="text-xs font-medium uppercase tracking-wider text-accent">
            Security Architecture
          </p>
          <h2 className="mt-2 font-display text-2xl font-medium tracking-tight text-text sm:text-3xl">
            Hardened from the inside out.
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-muted">
            A security platform should model the same discipline it recommends. SurfaceWatch enforces
            strict tenant boundaries, transport hardening, and authorised-scope verification by default.
          </p>
        </div>

        <div className="gsap-security-grid mt-10 grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="gsap-security-panel border border-border bg-surface p-6">
            <h3 className="text-sm font-semibold text-text">Application &amp; Tenant Controls</h3>
            <ul className="mt-4 space-y-3">
              {PLATFORM_CONTROLS.map((item) => (
                <li key={item} className="flex items-start gap-2.5 text-sm text-muted">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-accent" aria-hidden="true" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="gsap-security-panel border border-border bg-surface p-6">
            <h3 className="text-sm font-semibold text-text">Authorised Scanning &amp; Scope Safety</h3>
            <ul className="mt-4 space-y-3">
              {SCAN_SAFETY_CONTROLS.map((item) => (
                <li key={item} className="flex items-start gap-2.5 text-sm text-muted">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-accent" aria-hidden="true" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Report Deliverable Preview                                                  */
/* -------------------------------------------------------------------------- */

export function LandingReportPreview() {
  return (
    <section
      id="reports"
      className="scroll-section border-t border-border bg-surface/50 py-16 sm:py-24"
    >
      <div className="mx-auto grid w-full max-w-6xl gap-10 px-4 sm:px-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)] lg:items-center">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-accent">
            Actionable Deliverables
          </p>
          <h2 className="mt-2 font-display text-2xl font-medium tracking-tight text-text sm:text-3xl">
            Every scan writes its own remediation report.
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-muted">
            Findings alone do not reduce risk. As soon as a scan completes, SurfaceWatch generates
            a structured PDF report and allows instant CSV or JSON exports with priority SLAs,
            containment actions, step-by-step fixes, hardening controls, and verification commands.
          </p>
          <div className="mt-6 flex flex-wrap gap-3">
            <Link href="/register" className={buttonClass("primary", "md")}>
              Generate your first report
            </Link>
            <Link href="/login?next=/reports" className={buttonClass("secondary", "md")}>
              Open Reports console
            </Link>
          </div>
        </div>

        <div className="border border-border bg-bg p-6">
          <div className="flex items-center justify-between border-b border-border pb-3">
            <div>
              <p className="font-mono text-xs font-semibold text-text">
                lab.democorp.example scan report
              </p>
              <p className="mt-0.5 text-xs text-muted">Auto-generated PDF · Ready for download</p>
            </div>
            <span className="rounded border border-border bg-accent-subtle px-2 py-0.5 font-mono text-xs font-medium text-accent">
              P0 - P3 SLA
            </span>
          </div>

          <dl className="mt-4 space-y-3 text-xs">
            <div className="border-b border-border pb-2.5">
              <dt className="font-semibold text-text">1. Prioritised Remediation Roadmap</dt>
              <dd className="mt-1 text-muted">
                Orders Critical (24h), High (7d), Medium (30d), and Low (90d) items by CVSS and asset exposure.
              </dd>
            </div>
            <div className="border-b border-border pb-2.5">
              <dt className="font-semibold text-text">2. Attack-Surface Tightening Checklist</dt>
              <dd className="mt-1 text-muted">
                Flags what needs tightening across Network Ports, TLS, CORS/Cookies, DNS, and Patching.
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-text">3. Step-by-Step Fix &amp; Verification</dt>
              <dd className="mt-1 text-muted">
                Includes immediate containment, exact configuration steps, and `dig` / `nmap` / `curl` validation commands.
              </dd>
            </div>
          </dl>
        </div>
      </div>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* CTA banner                                                                  */
/* -------------------------------------------------------------------------- */

export function LandingCta() {
  return (
    <section className="dark border-y border-border bg-bg">
      <div className="mx-auto flex w-full max-w-6xl flex-col items-center gap-6 px-4 py-16 text-center sm:px-6 sm:py-20">
        <h2 className="max-w-2xl font-display text-2xl font-medium tracking-tight text-text sm:text-4xl">
          Map your exposure. Tighten every surface.
        </h2>
        <p className="max-w-lg text-sm leading-relaxed text-muted">
          Test the full 5-stage pipeline immediately in the Cyber-Range Sandbox, or verify a
          domain you own and receive an automated remediation report in minutes.
        </p>
        <div className="flex flex-wrap justify-center gap-3">
          <Link href="/register" className={buttonClass("primary", "lg")}>
            Get started free
          </Link>
          <Link href="/login" className={buttonClass("secondary", "lg")}>
            Sign in to console
          </Link>
        </div>
      </div>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/* Footer                                                                      */
/* -------------------------------------------------------------------------- */

const FOOTER_LINKS = [
  { label: "Pipeline", href: "/#pipeline" },
  { label: "Capabilities", href: "/#capabilities" },
  { label: "Security", href: "/#security" },
  { label: "Reports", href: "/#reports" },
  { label: "Privacy", href: "/privacy" },
  { label: "Terms", href: "/terms" },
  { label: "Log in", href: "/login" },
];

export function LandingFooter() {
  const year = new Date().getFullYear();

  return (
    <footer className="border-t border-border bg-bg">
      <div className="mx-auto flex w-full max-w-6xl flex-col items-center justify-between gap-4 px-4 py-7 sm:flex-row sm:px-6">
        <Link href="/" className="flex items-center gap-2 text-text transition-colors hover:text-accent">
          <Logo size={16} />
          <span className="text-xs font-semibold tracking-tight">SurfaceWatch</span>
        </Link>

        <ul className="flex flex-wrap items-center justify-center gap-5">
          {FOOTER_LINKS.map((link) => (
            <li key={link.label}>
              <Link href={link.href} className="text-xs text-muted transition-colors hover:text-text">
                {link.label}
              </Link>
            </li>
          ))}
        </ul>

        <p className="text-xs text-muted">© {year} SurfaceWatch</p>
      </div>
    </footer>
  );
}
