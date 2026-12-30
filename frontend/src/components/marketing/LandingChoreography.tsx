"use client";

/**
 * GSAP + ScrollTrigger entrance choreography for the landing page.
 * Respects `prefers-reduced-motion` via `gsap.matchMedia()` and animates
 * transform/opacity properties only (`y`, `autoAlpha`).
 */

import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { useEffect } from "react";

export function LandingChoreography() {
  useEffect(() => {
    gsap.registerPlugin(ScrollTrigger);
    const mm = gsap.matchMedia();

    mm.add("(prefers-reduced-motion: no-preference)", () => {
      const ctx = gsap.context(() => {
        gsap.from(".gsap-hero-stagger", {
          autoAlpha: 0,
          y: 16,
          duration: 0.5,
          stagger: 0.07,
          ease: "power2.out",
          clearProps: "transform",
        });

        const sections = [
          { parent: ".gsap-stats-band", child: ".gsap-stat-cell" },
          { parent: ".gsap-pipeline-grid", child: ".gsap-pipeline-step" },
          { parent: ".gsap-features-grid", child: ".gsap-feature-cell" },
          { parent: ".gsap-security-grid", child: ".gsap-security-panel" },
        ];

        for (const { parent, child } of sections) {
          const el = document.querySelector(parent);
          if (!el) continue;
          gsap.from(child, {
            autoAlpha: 0,
            y: 16,
            duration: 0.42,
            stagger: 0.06,
            ease: "power2.out",
            clearProps: "transform",
            scrollTrigger: {
              trigger: el,
              start: "top 86%",
              once: true,
            },
          });
        }
      });

      return () => ctx.revert();
    });

    return () => mm.revert();
  }, []);

  return null;
}
