"use client";

import { useCallback, useState } from "react";

import { PlusIcon, RefreshIcon, TrashIcon } from "@/components/app/icons";
import { useAuth } from "@/components/providers/AuthProvider";
import { useToast } from "@/components/providers/ToastProvider";
import { Chip, SeverityBadge } from "@/components/ui/Badge";
import { Button, IconButton } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Card";
import { EmptyState, ErrorState } from "@/components/ui/EmptyState";
import { Input, Select } from "@/components/ui/Input";
import { ConfirmModal, Modal } from "@/components/ui/Modal";
import { Mono } from "@/components/ui/Mono";
import { SkeletonList } from "@/components/ui/Skeleton";
import { formatRelative, SEVERITY_LABEL } from "@/lib/format";
import { useQuery } from "@/lib/hooks";
import type { NotificationChannel, NotificationChannelType, Severity } from "@/lib/types";
import { NOTIFICATION_CHANNEL_TYPES, SEVERITIES } from "@/lib/types";

const CHANNEL_LABEL: Record<NotificationChannelType, string> = {
  slack: "Slack",
  teams: "Microsoft Teams",
  discord: "Discord",
  email: "Email (SMTP)",
  pagerduty: "PagerDuty Events v2",
  webhook: "HTTPS Webhook",
};

const CHANNEL_TYPE_OPTIONS = NOTIFICATION_CHANNEL_TYPES.map((t) => ({
  value: t,
  label: CHANNEL_LABEL[t],
}));

const SEVERITY_OPTIONS = [...SEVERITIES].reverse().map((s) => ({
  value: s,
  label: `${SEVERITY_LABEL[s]} and above`,
}));

import { ApiError, api } from "@/lib/api";

export function AlertChannelsPanel() {
  const { hasRole } = useAuth();
  const { toast } = useToast();
  const canEdit = hasRole("admin");

  const [createOpen, setCreateOpen] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<NotificationChannel | null>(null);
  const [deleting, setDeleting] = useState(false);

  const channels = useQuery<NotificationChannel[]>(
    useCallback((signal) => api.alerts.list(signal), []),
    [],
  );

  const items = channels.data ?? [];

  async function sendTest(channel: NotificationChannel) {
    setTestingId(channel.id);
    try {
      const res = await api.alerts.test(channel.id);
      toast(res.detail, "success");
      channels.reload();
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Test delivery failed", "error");
      channels.reload();
    } finally {
      setTestingId(null);
    }
  }

  async function toggleEnabled(channel: NotificationChannel) {
    setTogglingId(channel.id);
    try {
      await api.alerts.update(channel.id, { is_enabled: !channel.is_enabled });
      toast(channel.is_enabled ? `${channel.name} paused` : `${channel.name} enabled`, "success");
      channels.reload();
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Could not update channel", "error");
    } finally {
      setTogglingId(null);
    }
  }

  async function confirmDelete() {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await api.alerts.remove(pendingDelete.id);
      toast(`Deleted '${pendingDelete.name}'`, "success");
      setPendingDelete(null);
      channels.reload();
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Could not delete channel", "error");
    } finally {
      setDeleting(false);
    }
  }

  return (
    <Panel
      title="Alert routing channels"
      subtitle="Route newly detected findings by severity threshold to Slack, Teams, Discord, Email, PagerDuty, or signed HTTPS webhooks."
      action={
        <div className="flex items-center gap-1">
          <IconButton
            aria-label="Refresh alert channels"
            onClick={channels.reload}
            disabled={channels.refreshing}
          >
            <RefreshIcon />
          </IconButton>
          {canEdit ? (
            <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
              <PlusIcon />
              Add channel
            </Button>
          ) : null}
        </div>
      }
      flush
    >
      {channels.loading ? (
        <div className="p-4">
          <SkeletonList rows={3} />
        </div>
      ) : channels.error ? (
        <ErrorState message={channels.error.message} onRetry={channels.reload} />
      ) : items.length === 0 ? (
        <EmptyState
          title="No custom alert channels"
          description="Add Slack, Microsoft Teams, Discord, Email, PagerDuty, or webhook destinations with per-channel severity thresholds."
          action={
            canEdit ? (
              <Button variant="primary" onClick={() => setCreateOpen(true)}>
                Add channel
              </Button>
            ) : undefined
          }
        />
      ) : (
        <ul className="divide-y divide-border">
          {items.map((channel) => (
            <li key={channel.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium text-text">{channel.name}</span>
                  <Chip>{CHANNEL_LABEL[channel.channel_type]}</Chip>
                  <SeverityBadge severity={channel.min_severity} />
                  {channel.is_enabled ? (
                    <Chip className="border-ok-fg/25 bg-ok-bg text-ok-fg">Enabled</Chip>
                  ) : (
                    <Chip>Paused</Chip>
                  )}
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
                  {channel.target_hint ? <Mono muted>{channel.target_hint}</Mono> : null}
                  {channel.last_delivered_at ? (
                    <span>Last delivered {formatRelative(channel.last_delivered_at)}</span>
                  ) : null}
                </div>
                {channel.last_error ? (
                  <p className="mt-1 text-xs text-sev-critical-fg">
                    Last delivery error: {channel.last_error}
                  </p>
                ) : null}
              </div>

              {canEdit ? (
                <div className="flex items-center gap-2">
                  <Button
                    size="sm"
                    onClick={() => void sendTest(channel)}
                    busy={testingId === channel.id}
                  >
                    Send test
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => void toggleEnabled(channel)}
                    busy={togglingId === channel.id}
                  >
                    {channel.is_enabled ? "Pause" : "Enable"}
                  </Button>
                  <IconButton
                    aria-label={`Delete ${channel.name}`}
                    size="sm"
                    onClick={() => setPendingDelete(channel)}
                  >
                    <TrashIcon />
                  </IconButton>
                </div>
              ) : null}
            </li>
          ))}
        </ul>
      )}

      <CreateChannelModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={() => {
          setCreateOpen(false);
          channels.reload();
        }}
      />

      <ConfirmModal
        open={pendingDelete !== null}
        onClose={() => setPendingDelete(null)}
        onConfirm={confirmDelete}
        busy={deleting}
        title="Delete alert channel?"
        description={
          pendingDelete
            ? `New findings will no longer be delivered to '${pendingDelete.name}'.`
            : ""
        }
        confirmLabel="Delete"
      />
    </Panel>
  );
}

function CreateChannelModal({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
}) {
  const { toast } = useToast();
  const [name, setName] = useState("");
  const [channelType, setChannelType] = useState<NotificationChannelType>("teams");
  const [minSeverity, setMinSeverity] = useState<Severity>("high");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [signingSecret, setSigningSecret] = useState("");
  const [routingKey, setRoutingKey] = useState("");
  const [recipientsText, setRecipientsText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function reset() {
    setName("");
    setWebhookUrl("");
    setSigningSecret("");
    setRoutingKey("");
    setRecipientsText("");
    setError(null);
  }

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const recipients =
        channelType === "email"
          ? recipientsText
              .split(/[\s,;]+/)
              .map((s) => s.trim())
              .filter(Boolean)
          : undefined;
      await api.alerts.create({
        name: name.trim(),
        channel_type: channelType,
        min_severity: minSeverity,
        is_enabled: true,
        webhook_url:
          channelType === "slack" ||
          channelType === "teams" ||
          channelType === "discord" ||
          channelType === "webhook"
            ? webhookUrl.trim()
            : undefined,
        signing_secret: channelType === "webhook" && signingSecret.trim() ? signingSecret.trim() : undefined,
        routing_key: channelType === "pagerduty" ? routingKey.trim() : undefined,
        recipients,
      });
      toast("Alert channel created", "success");
      reset();
      onCreated();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not create alert channel");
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
      title="Add alert channel"
      description="All destination URLs and credentials are validated against internal targets and encrypted at rest."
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
          <Button
            variant="primary"
            onClick={() => void submit()}
            busy={busy}
            disabled={name.trim().length < 2}
          >
            Save channel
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
          label="Channel name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="SOC Critical Triage"
          required
        />

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Select
            label="Destination type"
            value={channelType}
            options={CHANNEL_TYPE_OPTIONS}
            onValueChange={(v) => setChannelType(v as NotificationChannelType)}
          />
          <Select
            label="Minimum severity"
            value={minSeverity}
            options={SEVERITY_OPTIONS}
            onValueChange={(v) => setMinSeverity(v as Severity)}
          />
        </div>

        {channelType === "slack" ||
        channelType === "teams" ||
        channelType === "discord" ||
        channelType === "webhook" ? (
          <Input
            label="Webhook URL (HTTPS)"
            mono
            type="url"
            value={webhookUrl}
            onChange={(e) => setWebhookUrl(e.target.value)}
            placeholder={
              channelType === "slack"
                ? "https://hooks.slack.com/services/..."
                : channelType === "discord"
                  ? "https://discord.com/api/webhooks/..."
                  : channelType === "teams"
                    ? "https://tenant.webhook.office.com/webhookb2/..."
                    : "https://siem.example.com/webhooks/surfacewatch"
            }
            required
          />
        ) : null}

        {channelType === "webhook" ? (
          <Input
            label="HMAC signing secret (optional)"
            type="password"
            value={signingSecret}
            onChange={(e) => setSigningSecret(e.target.value)}
            placeholder="Used to compute X-SurfaceWatch-Signature (sha256=...)"
          />
        ) : null}

        {channelType === "pagerduty" ? (
          <Input
            label="PagerDuty Events v2 routing key"
            mono
            type="password"
            value={routingKey}
            onChange={(e) => setRoutingKey(e.target.value)}
            placeholder="32-character integration key"
            required
          />
        ) : null}

        {channelType === "email" ? (
          <Input
            label="Recipient email addresses"
            value={recipientsText}
            onChange={(e) => setRecipientsText(e.target.value)}
            placeholder="soc@example.com, ciso@example.com"
            hint="Comma-separated. Requires SMTP_HOST to be configured on the backend."
            required
          />
        ) : null}
      </div>
    </Modal>
  );
}
