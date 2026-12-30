"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

import { useAuth } from "@/components/providers/AuthProvider";
import { useToast } from "@/components/providers/ToastProvider";
import { Button } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { Mono } from "@/components/ui/Mono";
import { ApiError, api, tokens } from "@/lib/api";

export function DangerZonePanel() {
  const router = useRouter();
  const { user, organisation, hasRole, logout } = useAuth();
  const { toast } = useToast();

  const [deleteUserOpen, setDeleteUserOpen] = useState(false);
  const [deleteOrgOpen, setDeleteOrgOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [confirmName, setConfirmName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isOwner = hasRole("owner");

  function closeAll() {
    setDeleteUserOpen(false);
    setDeleteOrgOpen(false);
    setPassword("");
    setConfirmName("");
    setError(null);
  }

  async function submitDeleteAccount() {
    setBusy(true);
    setError(null);
    try {
      await api.auth.deleteMe(password);
      toast("Your account has been permanently deleted", "success");
      tokens.clear();
      logout();
      router.replace("/login");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not delete account");
    } finally {
      setBusy(false);
    }
  }

  async function submitDeleteOrg() {
    setBusy(true);
    setError(null);
    try {
      await api.auth.deleteOrganisation(password, confirmName.trim());
      toast("Organisation deleted permanently", "success");
      tokens.clear();
      logout();
      router.replace("/register");
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not delete organisation");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel
      title="Data & account deletion"
      subtitle="Permanent erasure of personal or organisational records (GDPR Right to Erasure)."
    >
      <div className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <p className="text-sm font-medium text-text">Delete my account</p>
            <p className="text-xs text-muted">
              Permanently deletes your user profile ({user?.email}) and revokes your sessions.
              Historical audit records anonymise your user link.
            </p>
          </div>
          <Button variant="danger" size="sm" onClick={() => setDeleteUserOpen(true)}>
            Delete account
          </Button>
        </div>

        {isOwner ? (
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
            <div>
              <p className="text-sm font-medium text-text">Delete organisation</p>
              <p className="text-xs text-muted">
                Owner only. Permanently deletes{" "}
                <span className="font-medium text-text">{organisation?.name}</span>, all team
                members, domains, assets, scans, findings, alert channels, API keys, and reports.
              </p>
            </div>
            <Button variant="danger" size="sm" onClick={() => setDeleteOrgOpen(true)}>
              Delete organisation
            </Button>
          </div>
        ) : null}
      </div>

      <Modal
        open={deleteUserOpen}
        onClose={closeAll}
        title="Delete your account?"
        description="This cannot be undone. Enter your current password to confirm permanent deletion."
        size="sm"
        footer={
          <>
            <Button onClick={closeAll} disabled={busy}>
              Cancel
            </Button>
            <Button
              variant="danger"
              onClick={() => void submitDeleteAccount()}
              busy={busy}
              disabled={!password}
            >
              Delete my account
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
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
          />
        </div>
      </Modal>

      <Modal
        open={deleteOrgOpen}
        onClose={closeAll}
        title="Delete entire organisation?"
        description="All organisation assets, findings, scans, reports, API keys, and user accounts will be permanently destroyed."
        size="sm"
        footer={
          <>
            <Button onClick={closeAll} disabled={busy}>
              Cancel
            </Button>
            <Button
              variant="danger"
              onClick={() => void submitDeleteOrg()}
              busy={busy}
              disabled={!password || confirmName.trim() !== organisation?.name}
            >
              Permanently delete organisation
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
          <p className="text-xs text-muted">
            Type <Mono>{organisation?.name ?? ""}</Mono> below to confirm.
          </p>
          <Input
            label="Organisation name confirmation"
            value={confirmName}
            onChange={(e) => setConfirmName(e.target.value)}
            placeholder={organisation?.name}
            required
          />
          <Input
            label="Current password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
          />
        </div>
      </Modal>
    </Panel>
  );
}
