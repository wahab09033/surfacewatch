"use client";

/**
 * Architectural hairline panels, flat telemetry strips, and page scaffolding.
 */

import Link from "next/link";

import { SpringNumber } from "@/components/providers/MotionProvider";
import { cn } from "@/lib/format";

export function Card({
  children,
  className,
  padded = true,
}: {
  children: React.ReactNode;
  className?: string;
  padded?: boolean;
}) {
  return (
    <div className={cn("rounded-lg border border-border bg-card", padded && "p-4", className)}>
      {children}
    </div>
  );
}

export function Panel({
  title,
  subtitle,
  action,
  children,
  className,
  bodyClassName,
  flush = false,
}: {
  title: React.ReactNode;
  subtitle?: React.ReactNode;
  action?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  bodyClassName?: string;
  flush?: boolean;
}) {
  return (
    <section className={cn("flex flex-col rounded-lg border border-border bg-card", className)}>
      <header className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
        <div className="min-w-0">
          <h2 className="truncate text-sm font-medium text-foreground">{title}</h2>
          {subtitle ? <p className="mt-0.5 truncate text-xs text-muted-foreground">{subtitle}</p> : null}
        </div>
        {action ? <div className="flex shrink-0 items-center gap-2">{action}</div> : null}
      </header>
      <div className={cn(!flush && "p-4", bodyClassName)}>{children}</div>
    </section>
  );
}

/**
 * Flat architectural horizontal telemetry strip (zero boxed card grids).
 * Uses shared hairline rules matching the S.E.E & Rootbound design grammar.
 */
export function TelemetryStrip({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "shadcn-telemetry-flat overflow-hidden rounded-lg border border-border bg-card",
        className,
      )}
    >
      <div className="-mb-px -mr-px grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 [&>*]:border-b [&>*]:border-r [&>*]:border-border">
        {children}
      </div>
    </div>
  );
}

export function StatCard({
  label,
  value,
  numericValue,
  decimals = 0,
  delta,
  tone = "neutral",
  icon,
  href,
  onClick,
  className,
}: {
  label: string;
  value: React.ReactNode;
  numericValue?: number;
  decimals?: number;
  delta?: React.ReactNode;
  tone?: "neutral" | "accent" | "ok" | "warn";
  icon?: React.ReactNode;
  href?: string;
  onClick?: () => void;
  className?: string;
}) {
  const interactive = Boolean(href || onClick);

  const renderedValue =
    numericValue !== undefined ? <SpringNumber value={numericValue} decimals={decimals} /> : value;

  const body = (
    <>
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted-foreground">{label}</span>
        {icon ? (
          <span className="text-muted-foreground" aria-hidden="true">
            {icon}
          </span>
        ) : null}
      </div>
      <div
        className={cn(
          "mt-2 text-2xl font-semibold tabular leading-none",
          tone === "accent" && "text-primary",
          tone === "ok" && "text-ok-fg",
          tone === "warn" && "text-warn-fg",
          tone === "neutral" && "text-foreground",
        )}
      >
        {renderedValue}
      </div>
      {delta ? <div className="mt-2 text-xs text-muted-foreground">{delta}</div> : null}
    </>
  );

  const shell = cn(
    "block bg-card p-4 text-left transition-colors",
    interactive && "hover:bg-surface",
    className,
  );

  if (href) {
    return (
      <Link href={href} className={shell}>
        {body}
      </Link>
    );
  }
  if (onClick) {
    return (
      <button type="button" onClick={onClick} className={cn(shell, "w-full")}>
        {body}
      </button>
    );
  }
  return <div className={shell}>{body}</div>;
}

export function PageHeader({
  title,
  description,
  actions,
  className,
}: {
  title: string;
  description?: string;
  actions?: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-wrap items-start justify-between gap-3 border-b border-border pb-4", className)}>
      <div className="min-w-0">
        <h1 className="font-display text-2xl font-medium tracking-[-0.015em] text-foreground">
          {title}
        </h1>
        {description ? <p className="mt-1 text-sm text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function DetailRow({
  label,
  children,
  className,
}: {
  label: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex items-baseline justify-between gap-4 py-2", className)}>
      <dt className="shrink-0 text-xs text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-right text-sm text-foreground">{children}</dd>
    </div>
  );
}

export function Divider({ className }: { className?: string }) {
  return <hr className={cn("border-0 border-t border-border", className)} />;
}

export function ProportionBar({
  segments,
  className,
}: {
  segments: { key: string; value: number; className: string; label: string }[];
  className?: string;
}) {
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  if (total === 0) {
    return <div className={cn("h-1.5 w-full rounded-full bg-surface", className)} aria-hidden="true" />;
  }

  return (
    <div className={cn("flex h-1.5 w-full overflow-hidden rounded-full bg-surface", className)} role="img">
      {segments
        .filter((segment) => segment.value > 0)
        .map((segment) => (
          <div
            key={segment.key}
            className={segment.className}
            style={{ width: `${Math.max((segment.value / total) * 100, 2)}%` }}
            title={`${segment.label}: ${segment.value}`}
          />
        ))}
    </div>
  );
}
