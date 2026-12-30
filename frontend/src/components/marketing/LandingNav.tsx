"use client";

import Link from "next/link";
import { useEffect, useState } from "react";

import { Logo } from "@/components/app/icons";
import { buttonClass } from "@/components/ui/buttonStyles";
import { cn } from "@/lib/format";

const NAV_LINKS = [
  { label: "Pipeline", href: "/#pipeline" },
  { label: "Capabilities", href: "/#capabilities" },
  { label: "Security", href: "/#security" },
  { label: "Reports", href: "/#reports" },
];

export function LandingNav() {
  const [scrolled, setScrolled] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  return (
    <header
      className={cn(
        "sticky top-0 z-40 transition-colors duration-200",
        scrolled || mobileOpen
          ? "border-b border-border bg-bg/90 supports-[backdrop-filter]:backdrop-blur-md"
          : "border-b border-transparent bg-transparent",
      )}
    >
      <nav
        aria-label="Primary"
        className="mx-auto flex h-14 w-full max-w-6xl items-center justify-between gap-4 px-4 sm:px-6"
      >
        <Link
          href="/"
          className="flex shrink-0 items-center gap-2.5 rounded text-text transition-colors hover:text-accent"
        >
          <Logo />
          <span className="text-sm font-semibold tracking-tight">SurfaceWatch</span>
          <span className="hidden items-center gap-1.5 rounded-full border border-border bg-surface px-2 py-0.5 text-xs font-medium text-muted sm:inline-flex">
            <span className="h-1.5 w-1.5 rounded-full bg-ok-fg" aria-hidden="true" />
            ASM v2
          </span>
        </Link>

        <ul className="hidden items-center gap-1 md:flex">
          {NAV_LINKS.map((link) => (
            <li key={link.href}>
              <Link
                href={link.href}
                className="rounded px-3 py-1.5 text-sm text-muted transition-colors hover:bg-surface hover:text-text"
              >
                {link.label}
              </Link>
            </li>
          ))}
        </ul>

        <div className="flex shrink-0 items-center gap-2">
          <Link href="/login" className={cn(buttonClass("ghost", "sm"), "hidden sm:inline-flex")}>
            Log in
          </Link>
          <Link href="/register" className={buttonClass("primary", "sm")}>
            Get started
          </Link>
          <button
            type="button"
            aria-expanded={mobileOpen}
            aria-controls="landing-mobile-menu"
            aria-label="Toggle navigation menu"
            onClick={() => setMobileOpen((prev) => !prev)}
            className="inline-flex h-8 w-8 items-center justify-center rounded border border-border bg-surface text-text md:hidden"
          >
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              {mobileOpen ? (
                <path
                  d="M4 4l8 8M12 4l-8 8"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinecap="round"
                />
              ) : (
                <path
                  d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinecap="round"
                />
              )}
            </svg>
          </button>
        </div>
      </nav>

      {mobileOpen && (
        <div
          id="landing-mobile-menu"
          className="border-t border-border bg-bg px-4 py-3 md:hidden"
        >
          <ul className="flex flex-col gap-1">
            {NAV_LINKS.map((link) => (
              <li key={link.href}>
                <Link
                  href={link.href}
                  onClick={() => setMobileOpen(false)}
                  className="block rounded px-3 py-2 text-sm text-text hover:bg-surface"
                >
                  {link.label}
                </Link>
              </li>
            ))}
            <li className="mt-1 border-t border-border pt-2">
              <Link
                href="/login"
                onClick={() => setMobileOpen(false)}
                className="block rounded px-3 py-2 text-sm font-medium text-accent hover:bg-surface"
              >
                Log in to console
              </Link>
            </li>
          </ul>
        </div>
      )}
    </header>
  );
}
