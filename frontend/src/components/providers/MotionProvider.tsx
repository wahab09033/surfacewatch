"use client";

/**
 * Motion choreography primitives powered by `motion/react`.
 *
 * Provides global reduced-motion respect, fast page/view transitions (sub-220ms),
 * subtle interactive tap compression, and spring-interpolated telemetry counters.
 */

import {
  AnimatePresence,
  MotionConfig,
  motion,
  useMotionValue,
  useSpring,
  useTransform,
} from "motion/react";
import { useEffect, useState } from "react";

const TRANSITION_CURVE = [0.16, 1, 0.3, 1] as const;

export function MotionProvider({ children }: { children: React.ReactNode }) {
  return <MotionConfig reducedMotion="user">{children}</MotionConfig>;
}

/** Smooth view transition on route or panel changes (< 220ms total). */
export function MotionViewFade({
  viewKey,
  children,
  className,
}: {
  viewKey: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <AnimatePresence mode="wait" initial={false}>
      <motion.div
        key={viewKey}
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        exit={{ opacity: 0, y: -4 }}
        transition={{ duration: 0.16, ease: TRANSITION_CURVE }}
        className={className}
      >
        {children}
      </motion.div>
    </AnimatePresence>
  );
}

/** Spring-interpolated numeric readout for KPIs and telemetry strips. */
export function SpringNumber({
  value,
  decimals = 0,
  prefix = "",
  suffix = "",
}: {
  value: number;
  decimals?: number;
  prefix?: string;
  suffix?: string;
}) {
  const motionVal = useMotionValue(value);
  const springVal = useSpring(motionVal, { stiffness: 180, damping: 24, mass: 0.8 });
  const formatted = useTransform(springVal, (latest) =>
    decimals > 0 ? latest.toFixed(decimals) : Math.round(latest).toLocaleString(),
  );
  const [display, setDisplay] = useState(() =>
    decimals > 0 ? value.toFixed(decimals) : Math.round(value).toLocaleString(),
  );

  useEffect(() => {
    motionVal.set(value);
  }, [motionVal, value]);

  useEffect(() => {
    return formatted.on("change", (next) => setDisplay(next));
  }, [formatted]);

  return (
    <span className="tabular">
      {prefix}
      {display}
      {suffix}
    </span>
  );
}
