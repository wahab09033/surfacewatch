"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";

import { AuthLayout, FormError, PASSWORD_HINT, validatePassword } from "@/components/app/AuthLayout";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { ApiError, api } from "@/lib/api";

function ResetPasswordInner() {
  const router = useRouter();
  const params = useSearchParams();
  const initialToken = params.get("token") ?? "";

  const [token, setToken] = useState(initialToken);
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});

  async function onSubmit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    const local: Record<string, string> = {};
    const problem = validatePassword(newPassword);
    if (problem) local.new_password = problem;
    if (newPassword !== confirm) local.confirm = "Passwords do not match";
    if (token.trim().length < 16) local.token = "Paste the full token from your reset email";

    if (Object.keys(local).length > 0) {
      setFieldErrors(local);
      return;
    }

    setFieldErrors({});
    setBusy(true);
    try {
      await api.auth.resetPassword(token.trim(), newPassword);
      setDone(true);
    } catch (caught) {
      if (caught instanceof ApiError) {
        setFieldErrors(caught.fieldErrors);
        setError(caught.message);
      } else {
        setError("Could not reach the API. Check that the backend is running.");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout
      title="Choose a new password"
      subtitle="Enter a strong password to regain access to your account."
      footer={
        <Link
          href="/login"
          className="font-medium text-text underline decoration-border underline-offset-2 hover:decoration-accent"
        >
          Back to sign in
        </Link>
      }
    >
      <FormError message={error} />

      {done ? (
        <div className="flex flex-col gap-4">
          <div className="rounded border border-border bg-surface p-3.5 text-sm leading-relaxed text-text">
            Your password has been updated and all prior sessions were signed out.
          </div>
          <Button variant="primary" size="lg" fullWidth onClick={() => router.replace("/login")}>
            Sign in now
          </Button>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="flex flex-col gap-4" noValidate>
          {!initialToken ? (
            <Input
              label="Reset token"
              value={token}
              onChange={(event) => setToken(event.target.value)}
              error={fieldErrors.token}
              mono
              required
              placeholder="Paste token from email"
            />
          ) : null}

          <Input
            label="New password"
            type="password"
            value={newPassword}
            onChange={(event) => setNewPassword(event.target.value)}
            error={fieldErrors.new_password}
            hint={PASSWORD_HINT}
            autoComplete="new-password"
            autoFocus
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
            disabled={!token.trim() || !newPassword || !confirm}
          >
            Update password
          </Button>
        </form>
      )}
    </AuthLayout>
  );
}

export default function ResetPasswordPage() {
  return (
    <Suspense fallback={null}>
      <ResetPasswordInner />
    </Suspense>
  );
}
