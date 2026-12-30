"use client";

import QRCode from "qrcode";
import { useEffect, useRef, useState } from "react";

import { CheckIcon, CopyIcon } from "@/components/app/icons";
import { useAuth } from "@/components/providers/AuthProvider";
import { useToast } from "@/components/providers/ToastProvider";
import { Chip } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { Mono } from "@/components/ui/Mono";
import { ApiError, api } from "@/lib/api";
import type { MfaSetup } from "@/lib/types";

export function MfaSection() {
  const { user, refreshUser } = useAuth();
  const { toast } = useToast();

  const [setupOpen, setSetupOpen] = useState(false);
  const [disableOpen, setDisableOpen] = useState(false);
  const [rotateOpen, setRotateOpen] = useState(false);

  const [setupData, setSetupData] = useState<MfaSetup | null>(null);
  const qrCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const [code, setCode] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!setupOpen || !setupData?.otpauth_uri || !qrCanvasRef.current) return;
    QRCode.toCanvas(qrCanvasRef.current, setupData.otpauth_uri, { width: 156, margin: 1 }).catch(
      () => undefined,
    );
  }, [setupOpen, setupData]);

  function resetAll() {
    setSetupOpen(false);
    setDisableOpen(false);
    setRotateOpen(false);
    setSetupData(null);
    setCode("");
    setCurrentPassword("");
    setError(null);
  }

  async function startSetup() {
    setBusy(true);
    setError(null);
    setBackupCodes(null);
    try {
      const data = await api.auth.mfa.setup();
      setSetupData(data);
      setSetupOpen(true);
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Could not start 2FA setup", "error");
    } finally {
      setBusy(false);
    }
  }

  async function confirmEnable() {
    setBusy(true);
    setError(null);
    try {
      const res = await api.auth.mfa.enable(code.trim());
      setBackupCodes(res.backup_codes);
      setCode("");
      await refreshUser();
      toast("Two-factor authentication enabled", "success");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Verification code was not accepted");
    } finally {
      setBusy(false);
    }
  }

  async function confirmDisable() {
    setBusy(true);
    setError(null);
    try {
      await api.auth.mfa.disable(currentPassword, code.trim());
      await refreshUser();
      resetAll();
      toast("Two-factor authentication disabled", "success");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not disable 2FA");
    } finally {
      setBusy(false);
    }
  }

  async function confirmRotate() {
    setBusy(true);
    setError(null);
    try {
      const res = await api.auth.mfa.rotateBackupCodes(code.trim());
      setBackupCodes(res.backup_codes);
      setCode("");
      setRotateOpen(false);
      toast("Generated 10 new backup recovery codes", "success");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not regenerate backup codes");
    } finally {
      setBusy(false);
    }
  }

  async function copyBackupCodes() {
    if (!backupCodes) return;
    await navigator.clipboard.writeText(backupCodes.join("\n"));
    setCopiedCodes(true);
    setTimeout(() => setCopiedCodes(false), 2000);
  }

  if (!user) return null;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <p className="text-sm font-medium text-text">Two-factor authentication (TOTP)</p>
            {user.mfa_enabled ? (
              <Chip className="border-ok-fg/25 bg-ok-bg text-ok-fg">Enabled</Chip>
            ) : (
              <Chip>Off</Chip>
            )}
          </div>
          <p className="mt-0.5 text-xs text-muted">
            {user.mfa_enabled
              ? "Authenticator app required at sign-in alongside single-use backup codes."
              : "Require a 6-digit authenticator code whenever you sign in with your password."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {user.mfa_enabled ? (
            <>
              <Button
                size="sm"
                onClick={() => {
                  setError(null);
                  setCode("");
                  setRotateOpen(true);
                }}
              >
                New backup codes
              </Button>
              <Button
                size="sm"
                variant="danger"
                onClick={() => {
                  setError(null);
                  setCode("");
                  setCurrentPassword("");
                  setDisableOpen(true);
                }}
              >
                Disable 2FA
              </Button>
            </>
          ) : (
            <Button size="sm" variant="primary" onClick={() => void startSetup()} busy={busy}>
              Enable 2FA
            </Button>
          )}
        </div>
      </div>

      {backupCodes && !setupOpen ? (
        <BackupCodesBanner
          codes={backupCodes}
          copied={copiedCodes}
          onCopy={() => void copyBackupCodes()}
          onDismiss={() => setBackupCodes(null)}
        />
      ) : null}

      <Modal
        open={setupOpen}
        onClose={resetAll}
        title={backupCodes ? "Save your backup recovery codes" : "Set up authenticator app"}
        description={
          backupCodes
            ? "Store these one-time recovery codes somewhere safe. Each code can be used once if you lose your authenticator device."
            : "Scan this QR code in Google Authenticator, 1Password, or Bitwarden, then enter the 6-digit code below."
        }
        size="md"
        footer={
          backupCodes ? (
            <Button variant="primary" onClick={resetAll}>
              Done
            </Button>
          ) : (
            <>
              <Button onClick={resetAll} disabled={busy}>
                Cancel
              </Button>
              <Button
                variant="primary"
                onClick={() => void confirmEnable()}
                busy={busy}
                disabled={code.trim().length < 6}
              >
                Verify & enable
              </Button>
            </>
          )
        }
      >
        {backupCodes ? (
          <BackupCodesBanner
            codes={backupCodes}
            copied={copiedCodes}
            onCopy={() => void copyBackupCodes()}
          />
        ) : setupData ? (
          <div className="flex flex-col gap-4">
            {error ? (
              <p
                role="alert"
                className="rounded border border-sev-critical-bg bg-sev-critical-bg px-3 py-2 text-sm text-sev-critical-fg"
              >
                {error}
              </p>
            ) : null}

            <div className="flex flex-col items-center gap-3 rounded border border-border bg-surface p-4 sm:flex-row sm:items-start">
              <canvas
                ref={qrCanvasRef}
                aria-label="TOTP setup QR code"
                className="shrink-0 rounded border border-border bg-white p-1"
              />
              <div className="min-w-0 flex-1">
                <p className="text-xs font-medium text-text">Manual setup key</p>
                <Mono className="mt-1 block break-all text-xs text-muted">{setupData.secret}</Mono>
                <p className="mt-2 text-xs text-muted">
                  Issuer: <span className="font-medium text-text">{setupData.issuer}</span>
                </p>
                <p className="text-xs text-muted">
                  Account: <span className="font-medium text-text">{setupData.account}</span>
                </p>
              </div>
            </div>

            <Input
              label="6-digit verification code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="123456"
              mono
              autoComplete="one-time-code"
              required
            />
          </div>
        ) : null}
      </Modal>

      <Modal
        open={disableOpen}
        onClose={resetAll}
        title="Disable two-factor authentication"
        description="Confirm your current password and a valid authenticator or backup code."
        size="sm"
        footer={
          <>
            <Button onClick={resetAll} disabled={busy}>
              Cancel
            </Button>
            <Button
              variant="danger"
              onClick={() => void confirmDisable()}
              busy={busy}
              disabled={!currentPassword || code.trim().length < 6}
            >
              Disable 2FA
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-3">
          {error ? (
            <p
              role="alert"
              className="rounded border border-sev-critical-bg bg-sev-critical-bg px-3 py-2 text-sm text-sev-critical-fg"
            >
              {error}
            </p>
          ) : null}
          <Input
            label="Current password"
            type="password"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            required
          />
          <Input
            label="Authenticator or backup code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder="123456 or ABCD-1234"
            mono
            required
          />
        </div>
      </Modal>

      <Modal
        open={rotateOpen}
        onClose={resetAll}
        title="Regenerate backup recovery codes"
        description="Replaces all existing unused backup codes with 10 fresh ones."
        size="sm"
        footer={
          <>
            <Button onClick={resetAll} disabled={busy}>
              Cancel
            </Button>
            <Button
              variant="primary"
              onClick={() => void confirmRotate()}
              busy={busy}
              disabled={code.trim().length < 6}
            >
              Generate codes
            </Button>
          </>
        }
      >
        <div className="flex flex-col gap-3">
          {error ? (
            <p
              role="alert"
              className="rounded border border-sev-critical-bg bg-sev-critical-bg px-3 py-2 text-sm text-sev-critical-fg"
            >
              {error}
            </p>
          ) : null}
          <Input
            label="Current 6-digit authenticator code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder="123456"
            mono
            required
          />
        </div>
      </Modal>
    </div>
  );
}

function BackupCodesBanner({
  codes,
  copied,
  onCopy,
  onDismiss,
}: {
  codes: string[];
  copied: boolean;
  onCopy: () => void;
  onDismiss?: () => void;
}) {
  return (
    <div className="rounded border border-border bg-surface p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs font-medium text-text">
          Recovery codes (each code works once, shown once):
        </p>
        <div className="flex items-center gap-2">
          <Button size="sm" onClick={onCopy}>
            {copied ? <CheckIcon /> : <CopyIcon />}
            {copied ? "Copied" : "Copy all"}
          </Button>
          {onDismiss ? (
            <Button size="sm" variant="ghost" onClick={onDismiss}>
              Dismiss
            </Button>
          ) : null}
        </div>
      </div>
      <div className="mt-2.5 grid grid-cols-2 gap-1.5 sm:grid-cols-5">
        {codes.map((c) => (
          <Mono
            key={c}
            className="rounded border border-border bg-bg px-2 py-1 text-center text-xs text-text"
          >
            {c}
          </Mono>
        ))}
      </div>
    </div>
  );
}
