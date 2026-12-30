"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

import { AuthLayout, FormError } from "@/components/app/AuthLayout";
import { useAuth } from "@/components/providers/AuthProvider";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { ApiError, api } from "@/lib/api";

export default function LoginPage() {
  const { login, completeMfaLogin, user, loading } = useAuth();
  const router = useRouter();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [ssoMode, setSsoMode] = useState(false);
  const [ssoIdentifier, setSsoIdentifier] = useState("");
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!loading && user) router.replace("/dashboard");
  }, [loading, user, router]);

  async function onSubmitCredentials(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    setFieldErrors({});
    setBusy(true);
    try {
      const outcome = await login(email.trim(), password);
      if (outcome.mfaRequired) {
        setMfaToken(outcome.mfaToken);
        setMfaCode("");
        setBusy(false);
      }
    } catch (caught) {
      if (caught instanceof ApiError) {
        setFieldErrors(caught.fieldErrors);
        setError(
          caught.status === 401
            ? "Those credentials did not match an active account."
            : caught.message,
        );
      } else {
        setError("Could not reach the API. Check that the backend is running.");
      }
      setBusy(false);
    }
  }

  async function onSubmitMfa(event: React.FormEvent) {
    event.preventDefault();
    if (!mfaToken) return;
    setError(null);
    setBusy(true);
    try {
      await completeMfaLogin(mfaToken, mfaCode.trim());
    } catch (caught) {
      if (caught instanceof ApiError) {
        setError(caught.message);
      } else {
        setError("Could not reach the API. Check that the backend is running.");
      }
      setBusy(false);
    }
  }

  async function onSubmitSso(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const redirectUri = `${window.location.origin}/sso/callback`;
      const res = await api.auth.sso.authorize(ssoIdentifier.trim(), redirectUri);
      window.location.assign(res.authorization_url);
    } catch (caught) {
      if (caught instanceof ApiError) {
        setError(caught.message);
      } else {
        setError("Could not start SSO login.");
      }
      setBusy(false);
    }
  }

  if (mfaToken) {
    if (ssoMode) {
    return (
      <AuthLayout
        title="Sign in with SSO"
        subtitle="Use your organisation's OIDC identity provider (Okta, Google, or Entra ID)."
        footer={
          <button
            type="button"
            className="font-medium text-text underline decoration-border underline-offset-2 hover:decoration-accent"
            onClick={() => {
              setSsoMode(false);
              setError(null);
            }}
          >
            Back to password sign in
          </button>
        }
      >
        <FormError message={error} />

        <form onSubmit={onSubmitSso} className="flex flex-col gap-4" noValidate>
          <Input
            label="Work email or verified domain"
            type="text"
            value={ssoIdentifier}
            onChange={(event) => setSsoIdentifier(event.target.value)}
            placeholder="you@company.com or company.com"
            autoFocus
            required
          />

          <Button
            type="submit"
            variant="primary"
            size="lg"
            fullWidth
            busy={busy}
            disabled={ssoIdentifier.trim().length < 3}
          >
            Continue with SSO
          </Button>
        </form>
      </AuthLayout>
    );
  }

  return (
      <AuthLayout
        title="Two-factor verification"
        subtitle={`Enter the 6-digit code from your authenticator app or an 8-character backup code for ${email.trim()}.`}
        footer={
          <button
            type="button"
            className="font-medium text-text underline decoration-border underline-offset-2 hover:decoration-accent"
            onClick={() => {
              setMfaToken(null);
              setMfaCode("");
              setError(null);
            }}
          >
            Back to sign in
          </button>
        }
      >
        <FormError message={error} />

        <form onSubmit={onSubmitMfa} className="flex flex-col gap-4" noValidate>
          <Input
            label="Verification code"
            name="code"
            value={mfaCode}
            onChange={(event) => setMfaCode(event.target.value)}
            placeholder="123456 or ABCD-1234"
            mono
            autoComplete="one-time-code"
            autoFocus
            required
          />

          <Button
            type="submit"
            variant="primary"
            size="lg"
            fullWidth
            busy={busy}
            disabled={mfaCode.trim().length < 6}
          >
            Verify and sign in
          </Button>
        </form>
      </AuthLayout>
    );
  }

  if (ssoMode) {
    return (
      <AuthLayout
        title="Sign in with SSO"
        subtitle="Use your organisation's OIDC identity provider (Okta, Google, or Entra ID)."
        footer={
          <button
            type="button"
            className="font-medium text-text underline decoration-border underline-offset-2 hover:decoration-accent"
            onClick={() => {
              setSsoMode(false);
              setError(null);
            }}
          >
            Back to password sign in
          </button>
        }
      >
        <FormError message={error} />

        <form onSubmit={onSubmitSso} className="flex flex-col gap-4" noValidate>
          <Input
            label="Work email or verified domain"
            type="text"
            value={ssoIdentifier}
            onChange={(event) => setSsoIdentifier(event.target.value)}
            placeholder="you@company.com or company.com"
            autoFocus
            required
          />

          <Button
            type="submit"
            variant="primary"
            size="lg"
            fullWidth
            busy={busy}
            disabled={ssoIdentifier.trim().length < 3}
          >
            Continue with SSO
          </Button>
        </form>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout
      title="Sign in to SurfaceWatch"
      subtitle="Attack surface management for security teams."
      footer={
        <>
          No organisation yet?{" "}
          <Link
            href="/register"
            className="font-medium text-text underline decoration-border underline-offset-2 hover:decoration-accent"
          >
            Create one
          </Link>
        </>
      }
    >
      <FormError message={error} />

      <form onSubmit={onSubmitCredentials} className="flex flex-col gap-4" noValidate>
        <Input
          label="Email"
          type="email"
          name="email"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          error={fieldErrors.email}
          autoComplete="email"
          autoFocus
          required
          placeholder="you@example.com"
        />

        <div className="flex flex-col gap-1.5">
          <Input
            label="Password"
            type="password"
            name="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            error={fieldErrors.password}
            autoComplete="current-password"
            required
          />
          <div className="flex justify-end">
            <Link
              href="/forgot-password"
              className="text-xs text-muted underline decoration-border underline-offset-2 hover:text-text hover:decoration-accent"
            >
              Forgot password?
            </Link>
          </div>
        </div>

        <Button
          type="submit"
          variant="primary"
          size="lg"
          fullWidth
          busy={busy}
          disabled={!email || !password}
        >
          Sign in
        </Button>

        <div className="relative my-1 flex items-center justify-center">
          <span className="h-px w-full bg-border" />
          <span className="bg-bg px-2 text-xs text-muted">or</span>
          <span className="h-px w-full bg-border" />
        </div>

        <Button
          type="button"
          variant="secondary"
          size="lg"
          fullWidth
          onClick={() => {
            setError(null);
            setSsoIdentifier(email.trim());
            setSsoMode(true);
          }}
        >
          Sign in with SSO
        </Button>
      </form>
    </AuthLayout>
  );
}
