"use client";

import { useCallback, useState } from "react";

import { CheckIcon, CopyIcon, PlusIcon, RefreshIcon } from "@/components/app/icons";
import { useAuth } from "@/components/providers/AuthProvider";
import { useToast } from "@/components/providers/ToastProvider";
import { Chip } from "@/components/ui/Badge";
import { Button, IconButton } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Card";
import { EmptyState, ErrorState } from "@/components/ui/EmptyState";
import { Input, Select } from "@/components/ui/Input";
import { ConfirmModal, Modal } from "@/components/ui/Modal";
import { Mono } from "@/components/ui/Mono";
import { SkeletonList } from "@/components/ui/Skeleton";
import { TBody, TD, TH, THead, TR, TableWrap } from "@/components/ui/Table";
import { ApiError, api } from "@/lib/api";
import { formatDateTime, formatRelative, titleCase } from "@/lib/format";
import { useQuery } from "@/lib/hooks";
import type { ApiKey, UserRole } from "@/lib/types";
import { USER_ROLES } from "@/lib/types";

const ROLE_RANK: Record<UserRole, number> = {
  viewer: 1,
  analyst: 2,
  admin: 3,
  owner: 4,
};

const EXPIRY_OPTIONS = [
  { value: "30", label: "30 days" },
  { value: "90", label: "90 days" },
  { value: "365", label: "1 year" },
  { value: "never", label: "No expiration" },
];

export function ApiKeysPanel() {
  const { user } = useAuth();
  const { toast } = useToast();
  const [createOpen, setCreateOpen] = useState(false);
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [pendingRevoke, setPendingRevoke] = useState<ApiKey | null>(null);
  const [revoking, setRevoking] = useState(false);

  const keys = useQuery<ApiKey[]>(
    useCallback((signal) => api.auth.apiKeys.list(signal), []),
    [],
  );

  const items = keys.data ?? [];

  async function copyRevealed() {
    if (!revealedKey) return;
    await navigator.clipboard.writeText(revealedKey);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  async function confirmRevoke() {
    if (!pendingRevoke) return;
    setRevoking(true);
    try {
      await api.auth.apiKeys.revoke(pendingRevoke.id);
      toast(`Revoked '${pendingRevoke.name}'`, "success");
      setPendingRevoke(null);
      keys.reload();
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Could not revoke API key", "error");
    } finally {
      setRevoking(false);
    }
  }

  return (
    <Panel
      title="API keys"
      subtitle="Scoped bearer credentials for CI pipelines and scripts."
      action={
        <div className="flex items-center gap-1">
          <IconButton aria-label="Refresh API keys" onClick={keys.reload} disabled={keys.refreshing}>
            <RefreshIcon />
          </IconButton>
          <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
            <PlusIcon />
            New key
          </Button>
        </div>
      }
      flush
    >
      {revealedKey ? (
        <div className="border-b border-border bg-ok-bg px-4 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="text-xs font-medium text-ok-fg">
                Copy your new API key now — it will never be shown again.
              </p>
              <Mono className="mt-1 block break-all text-xs text-text">{revealedKey}</Mono>
            </div>
            <div className="flex items-center gap-2">
              <Button size="sm" onClick={() => void copyRevealed()}>
                {copied ? <CheckIcon /> : <CopyIcon />}
                {copied ? "Copied" : "Copy"}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setRevealedKey(null)}>
                Dismiss
              </Button>
            </div>
          </div>
        </div>
      ) : null}

      {keys.loading ? (
        <div className="p-4">
          <SkeletonList rows={3} />
        </div>
      ) : keys.error ? (
        <ErrorState message={keys.error.message} onRetry={keys.reload} />
      ) : items.length === 0 ? (
        <EmptyState
          title="No API keys yet"
          description="Create a scoped key with Authorization: Bearer or X-API-Key for CI/CD automation."
          action={
            <Button variant="primary" onClick={() => setCreateOpen(true)}>
              Create API key
            </Button>
          }
        />
      ) : (
        <TableWrap>
          <THead>
            <TR>
              <TH>Name</TH>
              <TH width="110px">Prefix</TH>
              <TH width="90px">Role</TH>
              <TH width="110px">Status</TH>
              <TH align="right" width="120px">
                Last used
              </TH>
              <TH width="76px">
                <span className="sr-only">Actions</span>
              </TH>
            </TR>
          </THead>
          <TBody>
            {items.map((key) => {
              const expired = key.expires_at ? new Date(key.expires_at) <= new Date() : false;
              const revoked = Boolean(key.revoked_at);
              return (
                <TR key={key.id}>
                  <TD>
                    <span className="text-sm font-medium text-text">{key.name}</span>
                    {key.expires_at ? (
                      <span className="block text-xs text-muted">
                        Expires {formatDateTime(key.expires_at)}
                      </span>
                    ) : null}
                  </TD>
                  <TD>
                    <Mono muted className="text-xs">
                      {key.prefix}…
                    </Mono>
                  </TD>
                  <TD>
                    <Chip>{titleCase(key.role)}</Chip>
                  </TD>
                  <TD>
                    {revoked ? (
                      <Chip className="border-border bg-surface text-muted">Revoked</Chip>
                    ) : expired ? (
                      <Chip className="border-sev-high-bg bg-sev-high-bg text-sev-high-fg">
                        Expired
                      </Chip>
                    ) : (
                      <Chip className="border-ok-fg/25 bg-ok-bg text-ok-fg">Active</Chip>
                    )}
                  </TD>
                  <TD align="right">
                    <span className="text-xs text-muted">
                      {key.last_used_at ? formatRelative(key.last_used_at) : "Never"}
                    </span>
                  </TD>
                  <TD align="right">
                    {!revoked ? (
                      <Button size="sm" variant="ghost" onClick={() => setPendingRevoke(key)}>
                        Revoke
                      </Button>
                    ) : null}
                  </TD>
                </TR>
              );
            })}
          </TBody>
        </TableWrap>
      )}

      <CreateApiKeyModal
        open={createOpen}
        userRole={user?.role ?? "viewer"}
        onClose={() => setCreateOpen(false)}
        onCreated={(raw) => {
          setCreateOpen(false);
          setRevealedKey(raw);
          setCopied(false);
          keys.reload();
        }}
      />

      <ConfirmModal
        open={pendingRevoke !== null}
        onClose={() => setPendingRevoke(null)}
        onConfirm={confirmRevoke}
        busy={revoking}
        title="Revoke API key?"
        description={
          pendingRevoke
            ? `Any scripts using '${pendingRevoke.name}' (${pendingRevoke.prefix}…) will immediately receive 401 Unauthorized.`
            : ""
        }
        confirmLabel="Revoke key"
      />
    </Panel>
  );
}

function CreateApiKeyModal({
  open,
  userRole,
  onClose,
  onCreated,
}: {
  open: boolean;
  userRole: UserRole;
  onClose: () => void;
  onCreated: (rawKey: string) => void;
}) {
  const { toast } = useToast();
  const [name, setName] = useState("");
  const [role, setRole] = useState<UserRole>(userRole);
  const [expiry, setExpiry] = useState("90");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const allowedRoles = USER_ROLES.filter((r) => ROLE_RANK[r] <= ROLE_RANK[userRole]).map((r) => ({
    value: r,
    label: titleCase(r),
  }));

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const created = await api.auth.apiKeys.create({
        name: name.trim(),
        role,
        expires_in_days: expiry === "never" ? null : Number(expiry),
      });
      toast("API key created", "success");
      setName("");
      onCreated(created.api_key);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not create API key");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Create API key"
      description="Keys cannot hold a higher role than your own account."
      footer={
        <>
          <Button onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button
            variant="primary"
            onClick={() => void submit()}
            busy={busy}
            disabled={name.trim().length < 2}
          >
            Create key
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
          label="Key name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="GitHub Actions Nightly Scan"
          required
        />
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Select
            label="Role scope"
            value={role}
            options={allowedRoles}
            onValueChange={(v) => setRole(v as UserRole)}
          />
          <Select
            label="Expiration"
            value={expiry}
            options={EXPIRY_OPTIONS}
            onValueChange={setExpiry}
          />
        </div>
      </div>
    </Modal>
  );
}
