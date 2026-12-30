import React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { MotionProvider } from "@/components/providers/MotionProvider";
import { StatCard, TelemetryStrip } from "@/components/ui/Card";
import { Field, FieldError, FieldLabel, ToggleGroup } from "@/components/ui/Input";
import { api, buildQuery, tokens } from "@/lib/api";
import { cn, formatDuration, formatRelative, formatUntil } from "@/lib/format";

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  vi.restoreAllMocks();
});

describe("format helpers", () => {
  it("joins conditional class names cleanly", () => {
    expect(cn("a", false, null, undefined, "b")).toBe("a b");
  });

  it("formats durations cleanly across seconds and minutes", () => {
    expect(formatDuration(null)).toBe("—");
    expect(formatDuration(0.3)).toBe("<1s");
    expect(formatDuration(45)).toBe("45s");
    expect(formatDuration(125)).toBe("2m 5s");
  });

  it("treats bare UTC timestamps consistently", () => {
    const past = new Date(Date.now() - 180_000).toISOString().replace("Z", "");
    expect(formatRelative(past)).toMatch(/min/);

    const future = new Date(Date.now() + 3_600_000 * 5).toISOString().replace("Z", "");
    expect(formatUntil(future)).toMatch(/^in /);
  });
});

describe("api client & HttpOnly cookie refresh", () => {
  it("builds repeated query parameters cleanly", () => {
    expect(buildQuery({ severity: ["critical", "high"], open_only: true, empty: "" })).toBe(
      "?severity=critical&severity=high&open_only=true",
    );
  });

  it("sends explicit verification method when checking domain ownership", async () => {
    window.localStorage.setItem("sw.access_token", "valid-token");
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          verified: true,
          verification: {
            id: "dom-1",
            domain: "myseehub.vercel.app",
            status: "verified",
            verified_at: new Date().toISOString(),
            last_checked_at: new Date().toISOString(),
            last_error: null,
            created_at: new Date().toISOString(),
            verification_method: "http",
            record_name: null,
            record_value: null,
            apex_record_name: null,
            apex_record_value: null,
            well_known_url: null,
            well_known_value: null,
          },
          detail: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    const out = await api.auth.domains.verify("dom-1", "http");
    expect(out.verified).toBe(true);
    const callInit = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(JSON.parse(String(callInit.body))).toEqual({ method: "http" });
  });

  it("dispatches sandbox lab scan cleanly via POST /api/scans/sandbox", async () => {
    window.localStorage.setItem("sw.access_token", "valid-token");
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          id: "scan-sbx-1",
          org_id: "org-1",
          target: "lab.democorp.example",
          status: "queued",
          started_at: null,
          completed_at: null,
          config: { sandbox: true },
          current_stage: null,
          progress: 0,
          assets_discovered: 0,
          findings_count: 0,
          error: null,
          created_at: new Date().toISOString(),
          duration_seconds: null,
        }),
        { status: 202, headers: { "Content-Type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    const scan = await api.scans.sandbox();
    expect(scan.target).toBe("lab.democorp.example");
    expect(fetchMock.mock.calls[0]?.[0]).toContain("/api/scans/sandbox");
  });

  it("retries 401 via /api/auth/refresh with credentials include even when JS refresh token is absent", async () => {
    window.localStorage.setItem("sw.access_token", "expired-access");

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ detail: "Expired" }), { status: 401 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            access_token: "fresh-access",
            refresh_token: "fresh-refresh",
            token_type: "bearer",
            expires_in: 1800,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ id: "u-1", email: "a@b.example" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );

    vi.stubGlobal("fetch", fetchMock);

    const me = await api.auth.me();
    expect(me).toEqual({ id: "u-1", email: "a@b.example" });
    expect(fetchMock).toHaveBeenCalledTimes(3);

    const refreshInit = fetchMock.mock.calls[1]?.[1] as RequestInit;
    expect(refreshInit.credentials).toBe("include");
    expect(tokens.access()).toBe("fresh-access");
  });
});

describe("UI primitives", () => {
  it("renders ToggleGroup and emits value change", () => {
    const onChange = vi.fn();
    render(
      <ToggleGroup
        value="email"
        onValueChange={onChange}
        options={[
          { value: "email", label: "Email invite" },
          { value: "direct", label: "Direct password" },
        ]}
      />,
    );

    const emailBtn = screen.getByRole("button", { name: "Email invite" });
    const directBtn = screen.getByRole("button", { name: "Direct password" });
    expect(emailBtn).toHaveAttribute("aria-pressed", "true");
    expect(directBtn).toHaveAttribute("aria-pressed", "false");

    fireEvent.click(directBtn);
    expect(onChange).toHaveBeenCalledWith("direct");
  });

  it("renders TelemetryStrip with SpringNumber numeric KPI", async () => {
    render(
      <MotionProvider>
        <TelemetryStrip>
          <StatCard label="Open findings" value="14" numericValue={14} delta="2 critical" />
        </TelemetryStrip>
      </MotionProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("Open findings")).toBeInTheDocument();
      expect(screen.getByText("14")).toBeInTheDocument();
      expect(screen.getByText("2 critical")).toBeInTheDocument();
    });
  });

  it("renders FieldError with alert role", () => {
    render(
      <Field>
        <FieldLabel required>Domain</FieldLabel>
        <FieldError>Domain must be verified</FieldError>
      </Field>,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Domain must be verified");
  });
});
