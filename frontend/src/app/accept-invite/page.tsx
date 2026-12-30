"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";

import { AuthLayout, FormError, PASSWORD_HINT, validatePassword } from "@/components/app/AuthLayout";
import { useAuth } from "@/components/providers/AuthProvider";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { ApiError, api, tokens } from "@/lib/api";

function AcceptInviteInner() {
  const router = useRouter();
  const { refreshUser } = useAuth();
  const params = useSearchParams();
  const initialToken = params.get("token") ?? "";

  const [token, setToken] = useState(initialToken);
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  async function onSubmit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    const local: Record<string, string> = {};
    const problem = validatePassword(password);
    if (problem) local.password = problem;
    if (password !== confirm) local.confirm = "Passwords do not match";
    if (token.trim().length < 16) local.token = "Paste the full invitation token";

    if (Object.keys(local).length > 0) {
      setFieldErrors(local);
      return;
    }

    setFieldErrors({});
    setBusy(true);
    try {
      const pair = await api.auth.invitations.accept(
        token.trim(),
        password,
        fullName.trim() || null,
      );
      tokens.set(pair);
      await refreshUser();
      router.replace("/dashboard");
    } catch (caught) {
      if (caught instanceof ApiError) {
        setFieldErrors(caught.fieldErrors);
        setError(caught.message);
      } else {
        setError("Could not reach the API. Check that the backend is running.");
      }
      setBusy(false);
    }
  }

  return (
    <AuthLayout
      title="Join your team on SurfaceWatch"
      subtitle="Set your password to activate your invited account."
      footer={
        <Link
          href="/login"
          className="font-medium text-text underline decoration-border underline-offset-2 hover:decoration-accent"
        >
          Already have an account? Sign in
        </Link>
      }
    >
      <FormError message={error} />

      <form onSubmit={onSubmit} className="flex flex-col gap-4" noValidate>
        {!initialToken ? (
          <Input
            label="Invitation token"
            value={token}
            onChange={(event) => setToken(event.target.value)}
            error={fieldErrors.token}
            mono
            required
            placeholder="Paste invitation token"
          />
        ) : null}

        <Input
          label="Full name"
          value={fullName}
          onChange={(event) => setFullName(event.target.value)}
          placeholder="Optional"
          autoComplete="name"
        />

        <Input
          label="Password"
          type="password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          error={fieldErrors.password}
          hint={PASSWORD_HINT}
          autoComplete="new-password"
          required
        />

        <Input
          label="Confirm password"
          type="password"
          value={confirm}
          onChange={(event) => setConfirm(event.target.value)}
          error={fieldErrors.confirm}
          autoComplete="new-password"
          required
        />

        <Button
          type="submit"
          variant="primary"
          size="lg"
          fullWidth
          busy={busy}
          disabled={!token.trim() || !password || !confirm}
        >
          Accept invitation
        </Button>
      </form>
    </AuthLayout>
  );
}

export default function AcceptInvitePage() {
  return (
    <Suspense fallback={null}>
      <AcceptInviteInner />
    </Suspense>
  );
}
