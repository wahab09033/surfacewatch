import type { Metadata } from "next";
import Link from "next/link";

import { LandingNav } from "@/components/marketing/LandingNav";
import { LandingFooter } from "@/components/marketing/LandingSections";

export const metadata: Metadata = {
  title: "Terms of Service | SurfaceWatch",
  description: "Authorised scanning scope, domain verification, and acceptable use terms for SurfaceWatch.",
  robots: { index: true, follow: true },
};

export default function TermsPage() {
  return (
    <div className="min-h-screen bg-bg">
      <LandingNav />
      <main className="mx-auto w-full max-w-3xl px-4 py-14 sm:px-6 sm:py-20">
        <p className="text-xs font-medium uppercase tracking-wider text-accent">Legal</p>
        <h1 className="mt-2 font-display text-3xl font-medium tracking-tight text-text sm:text-4xl">
          Terms of Service
        </h1>
        <p className="mt-3 text-sm text-muted">
          Effective December 2026. SurfaceWatch is designed strictly for authorised external attack
          surface monitoring and defensive remediation.
        </p>

        <div className="mt-10 divide-y divide-border border-y border-border">
          <section className="py-6">
            <h2 className="text-base font-semibold text-text">1. Authorised Targets Only</h2>
            <p className="mt-2 text-sm leading-relaxed text-muted">
              You may only run live scans against domains and IP ranges your organisation owns or
              has explicit written authorisation to assess. Live scanning requires domain ownership
              verification via DNS TXT record or HTTP well-known token.
            </p>
          </section>

          <section className="py-6">
            <h2 className="text-base font-semibold text-text">2. Cyber-Range Sandbox</h2>
            <p className="mt-2 text-sm leading-relaxed text-muted">
              For evaluation and demonstration without live target ownership, use the built-in
              Cyber-Range Sandbox mode, which executes the full pipeline against isolated RFC 2606
              and RFC 5737 synthetic assets with zero external network traffic.
            </p>
          </section>

          <section className="py-6">
            <h2 className="text-base font-semibold text-text">3. Remediation Guidance</h2>
            <p className="mt-2 text-sm leading-relaxed text-muted">
              Auto-generated remediation playbooks and hardening checklists should be reviewed and
              validated in staging before applying changes to production infrastructure.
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
