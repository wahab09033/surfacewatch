import type { Config } from "tailwindcss";

/**
 * Tailored Precision Teal & shadcn/ui design token bindings.
 * Single theme source in globals.css; switched via `.dark` on <html>.
 */
const config: Config = {
  darkMode: "class",
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        background: "var(--background)",
        foreground: "var(--foreground)",
        card: "var(--card)",
        "card-foreground": "var(--card-foreground)",
        popover: "var(--popover)",
        "popover-foreground": "var(--popover-foreground)",
        primary: "var(--primary)",
        "primary-foreground": "var(--primary-foreground)",
        secondary: "var(--secondary)",
        "secondary-foreground": "var(--secondary-foreground)",
        muted: "var(--muted)",
        "muted-foreground": "var(--muted-foreground)",
        accent: "var(--accent)",
        "accent-foreground": "var(--accent-foreground)",
        "accent-hover": "var(--accent-hover)",
        "accent-subtle": "var(--accent-subtle)",
        destructive: "var(--destructive)",
        "destructive-foreground": "var(--destructive-foreground)",
        border: "var(--border)",
        "border-strong": "var(--border-strong)",
        input: "var(--input)",
        ring: "var(--ring)",

        /* Compatibility aliases mapped onto the unified semantic tokens */
        bg: "var(--bg)",
        surface: "var(--surface)",
        "surface-hover": "var(--surface-hover)",
        text: "var(--text)",

        /* Severity badges: muted washes behind AA-compliant foreground inks */
        "sev-critical-bg": "var(--sev-critical-bg)",
        "sev-critical-fg": "var(--sev-critical-fg)",
        "sev-high-bg": "var(--sev-high-bg)",
        "sev-high-fg": "var(--sev-high-fg)",
        "sev-medium-bg": "var(--sev-medium-bg)",
        "sev-medium-fg": "var(--sev-medium-fg)",
        "sev-low-bg": "var(--sev-low-bg)",
        "sev-low-fg": "var(--sev-low-fg)",
        "sev-info-bg": "var(--sev-info-bg)",
        "sev-info-fg": "var(--sev-info-fg)",

        "ok-bg": "var(--ok-bg)",
        "ok-fg": "var(--ok-fg)",
        "warn-bg": "var(--warn-bg)",
        "warn-fg": "var(--warn-fg)",
      },
      fontFamily: {
        sans: ["var(--font-sans)", "IBM Plex Sans", "-apple-system", "BlinkMacSystemFont", "sans-serif"],
        display: ["var(--font-display)", "Newsreader", "Georgia", "serif"],
        mono: ["var(--font-mono)", "JetBrains Mono", "SFMono-Regular", "Consolas", "monospace"],
      },
      fontSize: {
        /* Enforce a strict >= 12px floor even where legacy markup references 2xs */
        "2xs": ["0.75rem", { lineHeight: "1.125rem" }],
      },
      borderRadius: {
        DEFAULT: "6px",
        lg: "8px",
        xl: "10px",
      },
      /* Flat hairline depth — zero ambient glow shadows */
      boxShadow: {
        panel: "none",
        drawer: "-1px 0 0 var(--border)",
        modal: "0 12px 32px rgba(0, 0, 0, 0.16)",
        none: "none",
      },
      keyframes: {
        "fade-in": {
          from: { opacity: "0" },
          to: { opacity: "1" },
        },
        "slide-in": {
          from: { transform: "translateX(100%)" },
          to: { transform: "translateX(0)" },
        },
        "scale-in": {
          from: { opacity: "0", transform: "scale(0.98)" },
          to: { opacity: "1", transform: "scale(1)" },
        },
      },
      animation: {
        "fade-in": "fade-in 120ms ease-out",
        "slide-in": "slide-in 180ms cubic-bezier(0.16, 1, 0.3, 1)",
        "scale-in": "scale-in 140ms cubic-bezier(0.16, 1, 0.3, 1)",
      },
    },
  },
  plugins: [],
};

export default config;
