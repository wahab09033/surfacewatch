import type { Metadata } from "next";

import { LandingChoreography } from "@/components/marketing/LandingChoreography";
import { LandingNav } from "@/components/marketing/LandingNav";
import {
  LandingCta,
  LandingFeatures,
  LandingFooter,
  LandingHero,
  LandingPipeline,
  LandingReportPreview,
  LandingSecurityArchitecture,
  LandingStats,
} from "@/components/marketing/LandingSections";

export const metadata: Metadata = {
  title: "SurfaceWatch | Attack Surface Management & Automated Remediation",
  description:
    "Continuously discover internet-facing assets, correlate live NVD CVEs and subdomain takeovers, and generate actionable PDF, CSV, and JSON remediation reports.",
  robots: { index: true, follow: true },
  openGraph: {
    title: "SurfaceWatch | Your attack surface, mapped and remediated.",
    description:
      "Autonomous 5-stage attack surface discovery, CVE correlation, and automated remediation playbooks.",
    type: "website",
  },
};

export default function LandingPage() {
  return (
    <div className="min-h-screen bg-bg">
      <LandingChoreography />
      <LandingNav />
      <main>
        <LandingHero />
        <LandingStats />
        <LandingPipeline />
        <LandingFeatures />
        <LandingSecurityArchitecture />
        <LandingReportPreview />
        <LandingCta />
      </main>
      <LandingFooter />
    </div>
  );
}
