"use client";

import Link from "next/link";
import { useState } from "react";

import { AuthLayout, FormError } from "@/components/app/AuthLayout";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { ApiError, api } from "@/lib/api";

export default function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await api.auth.forgotPassword(email.trim());
      setSent(true);
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Could not submit your request. Check that the backend is running.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout
      title="Reset your password"
      subtitle="Enter your work email address to receive a one-time reset link."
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

      {sent ? (
        <div className="rounded border border-border bg-surface p-3.5 text-sm leading-relaxed text-text">
          If an active account exists for <span className="font-medium">{email.trim()}</span>, a
          password reset email has been sent. Check your inbox and open the link before it expires.
        </div>
      ) : (
        <form onSubmit={onSubmit} className="flex flex-col gap-4" noValidate>
          <Input
            label="Email"
            type="email"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            autoComplete="email"
            autoFocus
            required
            placeholder="you@example.com"
          />
          <Button type="submit" variant="primary" size="lg" fullWidth busy={busy} disabled={!email}>
            Send reset link
          </Button>
        </form>
      )}
    </AuthLayout>
  );
}
