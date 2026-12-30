"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";

import { AuthLayout, FormError } from "@/components/app/AuthLayout";
import { useAuth } from "@/components/providers/AuthProvider";
import { ApiError } from "@/lib/api";

function SsoCallbackInner() {
  const params = useSearchParams();
  const { completeSsoLogin } = useAuth();
  const [error, setError] = useState<string | null>(null);
  const started = useRef(false);

  const code = params.get("code");
  const state = params.get("state");
  const idpError = params.get("error_description") ?? params.get("error");

  useEffect(() => {
    if (started.current) return;
    if (idpError) {
      started.current = true;
      setError(`Identity provider returned an error: ${idpError}`);
      return;
    }
    if (!code || !state) {
      started.current = true;
      setError("Missing authorization code or state parameter from identity provider.");
      return;
    }

    started.current = true;
    const redirectUri = `${window.location.origin}/sso/callback`;
    completeSsoLogin(code, state, redirectUri).catch((caught: unknown) => {
      if (caught instanceof ApiError) {
        setError(caught.message);
      } else {
        setError("Could not complete SSO sign-in. Verify the identity provider configuration.");
      }
    });
  }, [code, state, idpError, completeSsoLogin]);

  return (
    <AuthLayout
      title={error ? "Single sign-on failed" : "Completing sign-in"}
      subtitle={
        error
          ? "Your identity provider session could not be verified."
          : "Verifying PKCE challenge and issuing your workspace session."
      }
      footer={
        <Link
          href="/login"
          className="font-medium text-text underline decoration-border underline-offset-2 hover:decoration-accent"
        >
          Back to sign in
        </Link>
      }
    >
      {error ? (
        <FormError message={error} />
      ) : (
        <div className="flex flex-col items-center gap-3 py-4 text-center">
          <div className="h-5 w-5 rounded-full border-2 border-primary border-t-transparent motion-safe:animate-spin" />
          <p className="text-sm text-muted">Validating OIDC token...</p>
        </div>
      )}
    </AuthLayout>
  );
}

export default function SsoCallbackPage() {
  return (
    <Suspense fallback={<div className="min-h-screen bg-bg" />}>
      <SsoCallbackInner />
    </Suspense>
  );
}
