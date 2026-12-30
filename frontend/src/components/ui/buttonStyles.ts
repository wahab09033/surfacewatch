/**
 * Shared shadcn-aligned button class recipes usable in both Server and Client Components.
 */

import { cn } from "@/lib/format";

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";
export type ButtonSize = "sm" | "md" | "lg";

export const BUTTON_BASE =
  "shadcn-btn inline-flex select-none items-center justify-center whitespace-nowrap rounded border font-medium";

export const BUTTON_VARIANTS: Record<ButtonVariant, string> = {
  primary:
    "border-primary bg-primary text-primary-foreground hover:bg-accent-hover hover:border-accent-hover disabled:hover:bg-primary",
  secondary: "border-border bg-card text-foreground hover:bg-surface disabled:hover:bg-card",
  ghost:
    "border-transparent bg-transparent text-muted-foreground hover:bg-surface hover:text-foreground disabled:hover:bg-transparent",
  danger:
    "border-sev-critical-bg bg-sev-critical-bg text-sev-critical-fg hover:border-sev-critical-fg/40",
};

export const BUTTON_SIZES: Record<ButtonSize, string> = {
  sm: "h-7 gap-1.5 px-2.5 text-xs",
  md: "h-8 gap-2 px-3 text-sm",
  lg: "h-10 gap-2 px-4 text-sm",
};

export function buttonClass(
  variant: ButtonVariant = "secondary",
  size: ButtonSize = "md",
): string {
  return cn(BUTTON_BASE, BUTTON_VARIANTS[variant], BUTTON_SIZES[size]);
}
