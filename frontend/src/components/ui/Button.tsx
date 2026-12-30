"use client";

import { motion } from "motion/react";
import { forwardRef } from "react";

import {
  BUTTON_BASE,
  BUTTON_SIZES,
  BUTTON_VARIANTS,
  type ButtonSize,
  type ButtonVariant,
} from "@/components/ui/buttonStyles";
import { cn } from "@/lib/format";

type Variant = ButtonVariant;
type Size = ButtonSize;

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  busy?: boolean;
  fullWidth?: boolean;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = "secondary", size = "md", busy = false, fullWidth, className, children, disabled, type, ...rest },
  ref,
) {
  const isDisabled = Boolean(disabled || busy);
  const {
    onAnimationStart: _onAnimStart,
    onDrag: _onDrag,
    onDragEnd: _onDragEnd,
    onDragStart: _onDragStart,
    ...buttonAttrs
  } = rest;

  return (
    <motion.button
      ref={ref}
      type={type ?? "button"}
      disabled={isDisabled}
      aria-busy={busy || undefined}
      whileHover={isDisabled ? undefined : { y: -1 }}
      whileTap={isDisabled ? undefined : { scale: 0.98 }}
      transition={{ duration: 0.14, ease: [0.16, 1, 0.3, 1] }}
      className={cn(
        "no-lift",
        BUTTON_BASE,
        "disabled:cursor-not-allowed disabled:opacity-50",
        BUTTON_VARIANTS[variant],
        BUTTON_SIZES[size],
        fullWidth && "w-full",
        className,
      )}
      {...buttonAttrs}
    >
      {busy ? <BusyDots /> : null}
      {children}
    </motion.button>
  );
});

function BusyDots() {
  return (
    <span className="flex items-center gap-[3px]" aria-hidden="true">
      {[0, 1, 2].map((i) => (
        <span
          key={i}
          className="h-1 w-1 rounded-full bg-current opacity-50 motion-safe:animate-pulse"
          style={{ animationDelay: `${i * 140}ms` }}
        />
      ))}
    </span>
  );
}

export const IconButton = forwardRef<
  HTMLButtonElement,
  Omit<ButtonProps, "fullWidth"> & { "aria-label": string }
>(function IconButton({ variant = "ghost", size = "md", className, ...rest }, ref) {
  return (
    <Button
      ref={ref}
      variant={variant}
      size={size}
      className={cn(
        "px-0",
        size === "sm" && "h-7 w-7",
        size === "md" && "h-8 w-8",
        size === "lg" && "h-10 w-10",
        className,
      )}
      {...rest}
    />
  );
});
