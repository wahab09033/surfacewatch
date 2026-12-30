import type { Metadata } from "next";
import Link from "next/link";

import { LandingNav } from "@/components/marketing/LandingNav";
import { LandingFooter } from "@/components/marketing/LandingSections";

export const metadata: Metadata = {
  title: "Privacy Policy | SurfaceWatch",
  description: "How SurfaceWatch handles organisation data, scan telemetry, and session security.",
  robots: { index: true, follow: true },
};

export default function PrivacyPage() {
  return (
    <div className="min-h-screen bg-bg">
      <LandingNav />
      <main className="mx-auto w-full max-w-3xl px-4 py-14 sm:px-6 sm:py-20">
        <p className="text-xs font-medium uppercase tracking-wider text-accent">Legal</p>
        <h1 className="mt-2 font-display text-3xl font-medium tracking-tight text-text sm:text-4xl">
          Privacy Policy
        </h1>
        <p className="mt-3 text-sm text-muted">
          Effective December 2026. SurfaceWatch processes only the domain, asset, and security
          telemetry required to operate your organisation&apos;s attack surface workspace.
        </p>

        <div className="mt-10 divide-y divide-border border-y border-border">
          <section className="py-6">
            <h2 className="text-base font-semibold text-text">1. Organisation &amp; Account Data</h2>
            <p className="mt-2 text-sm leading-relaxed text-muted">
              Account credentials are stored using salted bcrypt hashes. Authentication sessions use
              short-lived tokens and HttpOnly, SameSite refresh cookies with server-side revocation
              and audit logging.
            </p>
          </section>

          <section className="py-6">
            <h2 className="text-base font-semibold text-text">2. Scan Telemetry &amp; Tenant Isolation</h2>
            <p className="mt-2 text-sm leading-relaxed text-muted">
              All discovered assets, findings, schedules, and generated reports (PDF, CSV, JSON) are
              strictly scoped to your organisation identifier at the database layer. No tenant data
              is shared across organisations or used for external model training.
            </p>
          </section>

          <section className="py-6">
            <h2 className="text-base font-semibold text-text">3. Retention &amp; Deletion</h2>
            <p className="mt-2 text-sm leading-relaxed text-muted">
              Organisation administrators can export all findings and reports at any time or delete
              report artefacts and scan records directly from the console.
            </p>
          </section>
        </div>

        <div className="mt-8">
          <Link href="/" className="text-sm font-medium text-accent hover:underline">
            Back to SurfaceWatch home
          </Link>
        </div>
      </main>
      <LandingFooter />
    </div>
  );
}
