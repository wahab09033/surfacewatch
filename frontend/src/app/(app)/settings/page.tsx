"use client";

/**
 * Settings: organisation, account security (password, MFA), alert routing,
 * API keys, domain scope, team & invitations, and GDPR deletion.
 */

import { useCallback, useState } from "react";

import { AlertChannelsPanel } from "@/components/app/AlertChannelsPanel";
import { ApiKeysPanel } from "@/components/app/ApiKeysPanel";
import { PASSWORD_HINT, validatePassword } from "@/components/app/AuthLayout";
import { DangerZonePanel } from "@/components/app/DangerZonePanel";
import { DomainsPanel } from "@/components/app/DomainsPanel";
import { IntegrationsPanel } from "@/components/app/IntegrationsPanel";
import { CheckIcon, CopyIcon, PlusIcon, RefreshIcon, TrashIcon } from "@/components/app/icons";
import { MfaSection } from "@/components/app/MfaPanel";
import { useAuth } from "@/components/providers/AuthProvider";
import { useTheme } from "@/components/providers/ThemeProvider";
import type { ThemePreference } from "@/components/providers/ThemeProvider";
import { useToast } from "@/components/providers/ToastProvider";
import { Chip } from "@/components/ui/Badge";
import { Button, IconButton } from "@/components/ui/Button";
import { DetailRow, PageHeader, Panel } from "@/components/ui/Card";
import { EmptyState, ErrorState, NoMembersArt } from "@/components/ui/EmptyState";
import { Input, Select, ToggleGroup } from "@/components/ui/Input";
import { ConfirmModal, Modal } from "@/components/ui/Modal";
import { Mono } from "@/components/ui/Mono";
import { SkeletonList } from "@/components/ui/Skeleton";
import { TBody, TD, TH, THead, TR, TableWrap } from "@/components/ui/Table";
import { ApiError, api } from "@/lib/api";
import { cn, formatDateTime, formatRelative, pluralise, titleCase } from "@/lib/format";
import { useQuery } from "@/lib/hooks";
import type { OrgInvitation, User, UserRole } from "@/lib/types";
import { USER_ROLES } from "@/lib/types";

const THEME_OPTIONS: { value: ThemePreference; label: string }[] = [
  { value: "system", label: "Match system" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
];

const ROLE_DESCRIPTION: Record<UserRole, string> = {
  owner: "Full control over organisation settings, security policies, and ownership.",
  admin: "Manages the team, alert channels, domains, and every scan.",
  analyst: "Runs scans and triages findings.",
  viewer: "Read-only access to assets and findings.",
};

export default function SettingsPage() {
  const { user, organisation } = useAuth();

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title="Settings"
        description="Your organisation, account security, alert channels, and team access."
      />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Panel title="Organisation" subtitle="Scope and identity for every scan you run.">
          {!organisation ? (
            <SkeletonList rows={3} />
          ) : (
            <dl className="divide-y divide-border">
              <DetailRow label="Name">{organisation.name}</DetailRow>
              <DetailRow label="Primary domain">
                <Mono>{organisation.domain}</Mono>
              </DetailRow>
              <DetailRow label="Verified domains">
                {organisation.verified_domains.length === 0 ? (
                  <span className="text-muted">None</span>
                ) : (
                  <span className="flex flex-wrap justify-end gap-1">
                    {organisation.verified_domains.map((domain) => (
                      <Chip key={domain}>
                        <Mono>{domain}</Mono>
                      </Chip>
                    ))}
                  </span>
                )}
              </DetailRow>
              <DetailRow label="Created">
                <span title={formatDateTime(organisation.created_at)}>
                  {formatDateTime(organisation.created_at)}
                </span>
              </DetailRow>
            </dl>
          )}
          <p className="mt-3 border-t border-border pt-3 text-xs leading-relaxed text-muted">
            Scans are refused against hosts outside these domains, and every subdomain beneath a
            verified domain is in scope too. The list is managed under{" "}
            <span className="font-medium text-text">Scanning scope</span> below.
          </p>
        </Panel>

        <Panel title="Account & security" subtitle="Credentials, two-factor authentication, and role.">
          {!user ? (
            <SkeletonList rows={3} />
          ) : (
            <>
              <dl className="divide-y divide-border">
                <DetailRow label="Name">{user.full_name ?? "—"}</DetailRow>
                <DetailRow label="Email">
                  <Mono>{user.email}</Mono>
                </DetailRow>
                <DetailRow label="Role">
                  <span className="flex flex-col items-end gap-0.5">
                    <RoleChip role={user.role} />
                    <span className="text-xs text-muted">{ROLE_DESCRIPTION[user.role]}</span>
                  </span>
                </DetailRow>
                <DetailRow label="Last sign-in">
                  <span title={formatDateTime(user.last_login_at)}>
                    {formatRelative(user.last_login_at)}
                  </span>
                </DetailRow>
              </dl>
              <div className="mt-3 border-t border-border pt-3">
                <PasswordSection />
              </div>
              <div className="mt-3 border-t border-border pt-3">
                <MfaSection />
              </div>
            </>
          )}
        </Panel>

        <Panel title="Appearance" subtitle="Stored in this browser only.">
          <ThemeSection />
        </Panel>

        <SlackPanel />
      </div>

      <AlertChannelsPanel />

      <IntegrationsPanel />

      <ApiKeysPanel />

      <DomainsPanel />

      <TeamPanel />

      <DangerZonePanel />
    </div>
  );
}

function SlackPanel() {
  const { organisation, refreshUser, hasRole } = useAuth();
  const { toast } = useToast();

  const [url, setUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [removing, setRemoving] = useState(false);

  const canEdit = hasRole("admin");
  const configured = organisation?.slack_webhook_configured ?? false;

  const save = useCallback(async () => {
    const trimmed = url.trim();
    if (!trimmed) {
      setError("Paste the webhook URL Slack gave you.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await api.auth.setSlackWebhook(trimmed);
      await refreshUser();
      setUrl("");
      toast("Slack connected — critical findings will be posted to that channel", "success");
    } catch (err) {
      const message =
        err instanceof ApiError
          ? (err.fieldErrors.webhook_url ?? err.message)
          : "Could not save the webhook.";
      setError(message);
    } finally {
      setSaving(false);
    }
  }, [url, refreshUser, toast]);

  const test = useCallback(async () => {
    setTesting(true);
    try {
      await api.auth.testSlackWebhook();
      toast("Test message sent — check the channel", "success");
    } catch (err) {
      toast(err instanceof ApiError ? err.message : "The webhook could not be reached.", "error");
    } finally {
      setTesting(false);
    }
  }, [toast]);

  const remove = useCallback(async () => {
    setRemoving(true);
    try {
      await api.auth.setSlackWebhook(null);
      await refreshUser();
      setConfirmRemove(false);
      toast("Slack disconnected — critical findings will no longer be posted", "success");
    } catch (err) {
      toast(err instanceof ApiError ? err.message : "Could not disconnect Slack.", "error");
    } finally {
      setRemoving(false);
    }
  }, [refreshUser, toast]);

  return (
    <Panel title="Legacy Slack webhook" subtitle="Quick org-level webhook for critical CVE alerts.">
      {!organisation ? (
        <SkeletonList rows={2} />
      ) : (
        <>
          <dl className="divide-y divide-border">
            <DetailRow label="Status">
              {configured ? (
                <Chip className="border-ok-fg/25 bg-ok-bg text-ok-fg">Connected</Chip>
              ) : (
                <span className="text-muted">Not configured</span>
              )}
            </DetailRow>
            {configured && organisation.slack_webhook_hint ? (
              <DetailRow label="Webhook">
                <Mono className="text-xs">{organisation.slack_webhook_hint}</Mono>
              </DetailRow>
            ) : null}
          </dl>

          {canEdit ? (
            <div className="mt-3 flex flex-col gap-2 border-t border-border pt-3">
              <Input
                label={configured ? "Replace webhook URL" : "Webhook URL"}
                mono
                type="url"
                inputMode="url"
                autoComplete="off"
                placeholder="https://hooks.slack.com/services/T00/B00/xxxx"
                value={url}
                error={error ?? undefined}
                hint="Only hooks.slack.com URLs are accepted here. For Teams, Discord, Email, PagerDuty, or severity routing, use Alert routing channels below."
                onChange={(event) => {
                  setUrl(event.target.value);
                  setError(null);
                }}
              />
              <div className="flex flex-wrap items-center gap-2">
                <Button variant="primary" size="sm" onClick={() => void save()} busy={saving}>
                  {configured ? "Replace" : "Connect"}
                </Button>
                {configured ? (
                  <>
                    <Button size="sm" onClick={() => void test()} busy={testing}>
                      Send test
                    </Button>
                    <Button
                      variant="danger"
                      size="sm"
                      onClick={() => setConfirmRemove(true)}
                      disabled={removing}
                    >
                      Disconnect
                    </Button>
                  </>
                ) : null}
              </div>
            </div>
          ) : (
            <p className="mt-3 border-t border-border pt-3 text-xs leading-relaxed text-muted">
              Only admins and owners can modify alert webhooks.
            </p>
          )}
        </>
      )}

      <ConfirmModal
        open={confirmRemove}
        onClose={() => setConfirmRemove(false)}
        onConfirm={remove}
        title="Disconnect Slack?"
        description="Critical findings will stop being announced on this webhook. Custom alert routing channels remain active."
        confirmLabel="Disconnect"
        busy={removing}
      />
    </Panel>
  );
}

function RoleChip({ role }: { role: UserRole }) {
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center rounded border px-1.5 text-xs font-medium",
        role === "owner"
          ? "border-accent-subtle bg-accent-subtle text-accent"
          : "border-border bg-surface text-muted",
      )}
    >
      {titleCase(role)}
    </span>
  );
}

function ThemeSection() {
  const { preference, resolved, setPreference } = useTheme();

  return (
    <div className="flex flex-col gap-3">
      <Select
        label="Theme"
        value={preference}
        options={THEME_OPTIONS}
        onValueChange={setPreference}
        hint={
          preference === "system"
            ? `Following your system setting — currently ${resolved}.`
            : undefined
        }
        wrapperClassName="max-w-[240px]"
      />
      <div className="flex items-center gap-2 text-xs text-muted">
        <span className="inline-block h-4 w-4 rounded border border-border bg-bg" aria-hidden="true" />
        <span className="inline-block h-4 w-4 rounded border border-border bg-surface" aria-hidden="true" />
        <span className="inline-block h-4 w-4 rounded border border-border bg-accent" aria-hidden="true" />
        <span>Background, surface, precision teal.</span>
      </div>
    </div>
  );
}

function PasswordSection() {
  const { toast } = useToast();
  const { logout } = useAuth();
  const [open, setOpen] = useState(false);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function reset() {
    setCurrent("");
    setNext("");
    setConfirm("");
    setError(null);
  }

  const passwordIssue = next.length > 0 ? validatePassword(next) : null;
  const mismatch = confirm.length > 0 && next !== confirm;
  const valid = current.length > 0 && validatePassword(next) === null && next === confirm;

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      await api.auth.changePassword(current, next);
      toast("Password updated. Sign in again with your new password.", "success");
      reset();
      setOpen(false);
      logout();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not change your password.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="flex items-center justify-between gap-3">
        <div>
          <p className="text-sm font-medium text-text">Password</p>
          <p className="text-xs text-muted">
            Changing it signs out every other session on this account.
          </p>
        </div>
        <Button size="sm" onClick={() => setOpen(true)}>
          Change
        </Button>
      </div>

      <Modal
        open={open}
        onClose={() => {
          reset();
          setOpen(false);
        }}
        title="Change your password"
        description="You will be signed out and asked to sign in again."
        footer={
          <>
            <Button
              onClick={() => {
                reset();
                setOpen(false);
              }}
              disabled={busy}
            >
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void submit()} busy={busy} disabled={!valid}>
              Change password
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
            value={current}
            onChange={(event) => setCurrent(event.target.value)}
            autoComplete="current-password"
            required
          />
          <Input
            label="New password"
            type="password"
            value={next}
            onChange={(event) => setNext(event.target.value)}
            autoComplete="new-password"
            error={passwordIssue ?? undefined}
            hint={PASSWORD_HINT}
            required
          />
          <Input
            label="Confirm new password"
            type="password"
            value={confirm}
            onChange={(event) => setConfirm(event.target.value)}
            autoComplete="new-password"
            error={mismatch ? "These do not match." : undefined}
            required
          />
        </div>
      </Modal>
    </>
  );
}

function TeamPanel() {
  const { user, hasRole } = useAuth();
  const { toast } = useToast();
  const [inviteOpen, setInviteOpen] = useState(false);
  const [pendingRemove, setPendingRemove] = useState<User | null>(null);
  const [removing, setRemoving] = useState(false);
  const [updatingRoleId, setUpdatingRoleId] = useState<string | null>(null);
  const [revokingInviteId, setRevokingInviteId] = useState<string | null>(null);
  const [manualInviteUrl, setManualInviteUrl] = useState<string | null>(null);
  const [copiedInvite, setCopiedInvite] = useState(false);

  const canManage = hasRole("admin");

  const members = useQuery<User[]>(
    useCallback((signal) => api.auth.users(signal), []),
    [],
  );

  const invitations = useQuery<OrgInvitation[]>(
    useCallback(
      (signal) => (canManage ? api.auth.invitations.list(signal) : Promise.resolve([])),
      [canManage],
    ),
    [canManage],
  );

  const items = members.data ?? [];
  const active = items.filter((member) => member.is_active).length;
  const pendingInvites = (invitations.data ?? []).filter((inv) => inv.status === "pending");

  const editableRoleOptions = USER_ROLES.filter(
    (value) => value !== "owner" || user?.role === "owner",
  ).map((value) => ({ value, label: titleCase(value) }));

  async function changeRole(member: User, nextRole: UserRole) {
    if (nextRole === member.role) return;
    setUpdatingRoleId(member.id);
    try {
      await api.auth.updateUserRole(member.id, nextRole);
      toast(`Updated ${member.email} to ${titleCase(nextRole)}`, "success");
      members.reload();
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Could not change member role", "error");
    } finally {
      setUpdatingRoleId(null);
    }
  }

  async function confirmRemove() {
    if (!pendingRemove) return;
    setRemoving(true);
    try {
      await api.auth.removeUser(pendingRemove.id);
      toast(`${pendingRemove.email} deactivated`, "success");
      setPendingRemove(null);
      members.reload();
    } catch (caught) {
      toast(
        caught instanceof ApiError ? caught.message : "Could not deactivate that member",
        "error",
      );
    } finally {
      setRemoving(false);
    }
  }

  async function revokeInvite(inv: OrgInvitation) {
    setRevokingInviteId(inv.id);
    try {
      await api.auth.invitations.revoke(inv.id);
      toast(`Revoked invitation for ${inv.email}`, "success");
      invitations.reload();
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Could not revoke invitation", "error");
    } finally {
      setRevokingInviteId(null);
    }
  }

  async function copyInviteUrl() {
    if (!manualInviteUrl) return;
    await navigator.clipboard.writeText(manualInviteUrl);
    setCopiedInvite(true);
    setTimeout(() => setCopiedInvite(false), 2000);
  }

  return (
    <Panel
      title="Team"
      subtitle={
        members.loading
          ? undefined
          : `${active} active ${pluralise(active, "member")}${items.length > active ? ` · ${items.length - active} deactivated` : ""}`
      }
      action={
        <div className="flex items-center gap-1">
          <IconButton
            aria-label="Refresh team"
            onClick={() => {
              members.reload();
              invitations.reload();
            }}
            disabled={members.refreshing}
          >
            <RefreshIcon />
          </IconButton>
          {canManage ? (
            <Button variant="primary" size="sm" onClick={() => setInviteOpen(true)}>
              <PlusIcon />
              Invite member
            </Button>
          ) : null}
        </div>
      }
      flush
    >
      {manualInviteUrl ? (
        <div className="border-b border-border bg-surface px-4 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 flex-1">
              <p className="text-xs font-medium text-text">
                SMTP email is not configured on this server — share this one-time invitation link:
              </p>
              <Mono className="mt-1 block break-all text-xs text-muted">{manualInviteUrl}</Mono>
            </div>
            <div className="flex items-center gap-2">
              <Button size="sm" onClick={() => void copyInviteUrl()}>
                {copiedInvite ? <CheckIcon /> : <CopyIcon />}
                {copiedInvite ? "Copied" : "Copy link"}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setManualInviteUrl(null)}>
                Dismiss
              </Button>
            </div>
          </div>
        </div>
      ) : null}

      {members.loading ? (
        <div className="p-4">
          <SkeletonList rows={3} />
        </div>
      ) : members.error ? (
        <ErrorState message={members.error.message} onRetry={members.reload} />
      ) : items.length === 0 ? (
        <EmptyState
          illustration={<NoMembersArt />}
          title="No team members"
          description="Invite the people who need access to this organisation's attack surface."
          action={
            canManage ? (
              <Button variant="primary" onClick={() => setInviteOpen(true)}>
                Invite member
              </Button>
            ) : undefined
          }
        />
      ) : (
        <TableWrap>
          <THead>
            <TR>
              <TH>Member</TH>
              <TH width="150px">Role</TH>
              <TH width="100px">2FA</TH>
              <TH width="110px">State</TH>
              <TH align="right" width="140px">
                Last sign-in
              </TH>
              {canManage ? (
                <TH width="48px">
                  <span className="sr-only">Actions</span>
                </TH>
              ) : null}
            </TR>
          </THead>
          <TBody>
            {items.map((member) => {
              const canEditMemberRole =
                canManage &&
                member.id !== user?.id &&
                member.is_active &&
                (member.role !== "owner" || user?.role === "owner");
              return (
                <TR key={member.id}>
                  <TD>
                    <span className="flex flex-col gap-0.5">
                      <span className="text-sm text-text">
                        {member.full_name ?? "—"}
                        {member.id === user?.id ? (
                          <span className="ml-1.5 text-xs text-muted">(you)</span>
                        ) : null}
                      </span>
                      <Mono muted className="text-xs">
                        {member.email}
                      </Mono>
                    </span>
                  </TD>
                  <TD>
                    {canEditMemberRole ? (
                      <Select
                        aria-label={`Role for ${member.email}`}
                        value={member.role}
                        options={editableRoleOptions}
                        onValueChange={(value) => void changeRole(member, value as UserRole)}
                        disabled={updatingRoleId === member.id}
                        wrapperClassName="w-[125px]"
                      />
                    ) : (
                      <RoleChip role={member.role} />
                    )}
                  </TD>
                  <TD>
                    {member.mfa_enabled ? (
                      <Chip className="border-ok-fg/25 bg-ok-bg text-ok-fg">On</Chip>
                    ) : (
                      <span className="text-xs text-muted">Off</span>
                    )}
                  </TD>
                  <TD>
                    {member.is_active ? (
                      <span className="text-sm text-text">Active</span>
                    ) : (
                      <span className="text-sm text-muted">Deactivated</span>
                    )}
                  </TD>
                  <TD align="right">
                    <span
                      className="whitespace-nowrap text-xs text-muted"
                      title={formatDateTime(member.last_login_at)}
                    >
                      {member.last_login_at ? formatRelative(member.last_login_at) : "Never"}
                    </span>
                  </TD>
                  {canManage ? (
                    <TD>
                      {member.id !== user?.id && member.is_active ? (
                        <IconButton
                          aria-label={`Deactivate ${member.email}`}
                          size="sm"
                          onClick={() => setPendingRemove(member)}
                        >
                          <TrashIcon />
                        </IconButton>
                      ) : null}
                    </TD>
                  ) : null}
                </TR>
              );
            })}
          </TBody>
        </TableWrap>
      )}

      {canManage && pendingInvites.length > 0 ? (
        <div className="border-t border-border px-4 py-3">
          <h4 className="text-xs font-medium uppercase tracking-wide text-muted">
            Pending email invitations ({pendingInvites.length})
          </h4>
          <ul className="mt-2 divide-y divide-border rounded border border-border bg-bg">
            {pendingInvites.map((inv) => (
              <li key={inv.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Mono className="text-xs">{inv.email}</Mono>
                  <RoleChip role={inv.role} />
                  <span className="text-xs text-muted">
                    Expires {formatDateTime(inv.expires_at)}
                  </span>
                </div>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => void revokeInvite(inv)}
                  busy={revokingInviteId === inv.id}
                >
                  Revoke
                </Button>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <InviteModal
        open={inviteOpen}
        onClose={() => setInviteOpen(false)}
        onInvited={(inviteUrl) => {
          setInviteOpen(false);
          if (inviteUrl) {
            setManualInviteUrl(inviteUrl);
            setCopiedInvite(false);
          }
          members.reload();
          invitations.reload();
        }}
      />

      <ConfirmModal
        open={pendingRemove !== null}
        onClose={() => setPendingRemove(null)}
        onConfirm={confirmRemove}
        busy={removing}
        title="Deactivate this member?"
        description={
          pendingRemove
            ? `${pendingRemove.email} will be signed out immediately and will no longer be able to sign in. Their record and past activity are kept.`
            : ""
        }
        confirmLabel="Deactivate"
      />
    </Panel>
  );
}

function InviteModal({
  open,
  onClose,
  onInvited,
}: {
  open: boolean;
  onClose: () => void;
  onInvited: (manualInviteUrl?: string | null) => void;
}) {
  const { toast } = useToast();
  const { user } = useAuth();
  const [mode, setMode] = useState<"email" | "direct">("email");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<UserRole>("analyst");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const roleOptions = USER_ROLES.filter((value) => value !== "owner" || user?.role === "owner").map(
    (value) => ({ value, label: titleCase(value) }),
  );

  function reset() {
    setEmail("");
    setFullName("");
    setPassword("");
    setRole("analyst");
    setError(null);
  }

  const passwordIssue = mode === "direct" && password.length > 0 ? validatePassword(password) : null;
  const valid =
    email.includes("@") && (mode === "email" || validatePassword(password) === null);

  async function submit() {
    setBusy(true);
    setError(null);
    const normalisedEmail = email.trim().toLowerCase();
    try {
      if (mode === "email") {
        const res = await api.auth.invitations.create({
          email: normalisedEmail,
          role,
          full_name: fullName.trim() || null,
        });
        toast(
          res.email_sent
            ? `Invitation emailed to ${normalisedEmail}`
            : `Invitation link created for ${normalisedEmail}`,
          "success",
        );
        reset();
        onInvited(res.invite_url);
      } else {
        await api.auth.invite({
          email: normalisedEmail,
          password,
          role,
          full_name: fullName.trim() || null,
        });
        toast(`${normalisedEmail} added to the team`, "success");
        reset();
        onInvited(null);
      }
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not invite that member.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={() => {
        reset();
        onClose();
      }}
      title="Invite a team member"
      description="Send a one-time invitation link or create their account directly with an initial password."
      footer={
        <>
          <Button
            onClick={() => {
              reset();
              onClose();
            }}
            disabled={busy}
          >
            Cancel
          </Button>
          <Button variant="primary" onClick={() => void submit()} busy={busy} disabled={!valid}>
            {mode === "email" ? "Send invitation" : "Add member"}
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

        <ToggleGroup
          value={mode}
          onValueChange={setMode}
          className="flex w-full [&>button]:flex-1"
          options={[
            { value: "email", label: "Email invitation link" },
            { value: "direct", label: "Set initial password" },
          ]}
        />

        <Input
          label="Email"
          type="email"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          placeholder="analyst@example.com"
          mono
          autoCapitalize="none"
          spellCheck={false}
          required
        />
        <Input
          label="Full name"
          value={fullName}
          onChange={(event) => setFullName(event.target.value)}
          placeholder="Optional"
        />
        {mode === "direct" ? (
          <Input
            label="Initial password"
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoComplete="new-password"
            error={passwordIssue ?? undefined}
            hint={PASSWORD_HINT}
            required
          />
        ) : null}
        <Select
          label="Role"
          value={role}
          options={roleOptions}
          onValueChange={setRole}
          hint={ROLE_DESCRIPTION[role]}
        />
      </div>
    </Modal>
  );
}
