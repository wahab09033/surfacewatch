"use client";

/**
 * Organisation-level integrations panel (Settings):
 * - OIDC Single Sign-On (Authorization Code + PKCE for Okta / Google / Entra ID)
 * - Jira Cloud issue export
 */

import { useCallback, useEffect, useState } from "react";

import { useAuth } from "@/components/providers/AuthProvider";
import { useToast } from "@/components/providers/ToastProvider";
import { Chip } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Card";
import { ErrorState } from "@/components/ui/EmptyState";
import { Input, Select, Toggle } from "@/components/ui/Input";
import { ConfirmModal } from "@/components/ui/Modal";
import { SkeletonList } from "@/components/ui/Skeleton";
import { ApiError, api } from "@/lib/api";
import { useQuery } from "@/lib/hooks";
import type { JiraConfig, SsoProviderConfig, UserRole } from "@/lib/types";

const SSO_ROLE_OPTIONS: { value: UserRole; label: string }[] = [
  { value: "viewer", label: "Viewer (read-only)" },
  { value: "analyst", label: "Analyst (scans and triage)" },
  { value: "admin", label: "Admin (manage team & integrations)" },
];

export function IntegrationsPanel() {
  const { hasRole } = useAuth();
  if (!hasRole("admin")) return null;

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
      <SsoConfigPanel />
      <JiraConfigPanel />
    </div>
  );
}

function SsoConfigPanel() {
  const { toast } = useToast();
  const ssoQuery = useQuery<SsoProviderConfig | null>(
    useCallback((signal) => api.auth.sso.getConfig(signal), []),
    [],
  );

  const [providerName, setProviderName] = useState("Okta");
  const [issuerUrl, setIssuerUrl] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [scopes, setScopes] = useState("openid email profile");
  const [allowedDomains, setAllowedDomains] = useState("");
  const [defaultRole, setDefaultRole] = useState<UserRole>("analyst");
  const [autoProvision, setAutoProvision] = useState(true);
  const [isEnabled, setIsEnabled] = useState(true);
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const d = ssoQuery.data;
    if (!d || !d.issuer_url) return;
    setProviderName(d.provider_name ?? "Okta");
    setIssuerUrl(d.issuer_url ?? "");
    setClientId(d.client_id ?? "");
    setClientSecret("");
    setScopes(d.scopes ?? "openid email profile");
    setAllowedDomains(Array.isArray(d.allowed_domains) ? d.allowed_domains.join(", ") : "");
    setDefaultRole(d.default_role ?? "analyst");
    setAutoProvision(Boolean(d.auto_provision ?? true));
    setIsEnabled(Boolean(d.is_enabled ?? true));
  }, [ssoQuery.data]);

  async function save() {
    setError(null);
    setSaving(true);
    try {
      const domains = allowedDomains
        .split(/[,\s]+/)
        .map((d) => d.trim().toLowerCase())
        .filter(Boolean);
      await api.auth.sso.saveConfig({
        provider_name: providerName.trim(),
        issuer_url: issuerUrl.trim(),
        client_id: clientId.trim(),
        client_secret: clientSecret.trim() ? clientSecret.trim() : undefined,
        scopes: scopes.trim() || "openid email profile",
        allowed_domains: domains,
        auto_provision: autoProvision,
        default_role: defaultRole,
        is_enabled: isEnabled,
      });
      setClientSecret("");
      toast("OIDC SSO configuration saved", "success");
      ssoQuery.reload();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not save SSO settings.");
    } finally {
      setSaving(false);
    }
  }

  async function remove() {
    setRemoving(true);
    try {
      await api.auth.sso.deleteConfig();
      setConfirmRemove(false);
      setIssuerUrl("");
      setClientId("");
      setClientSecret("");
      setAllowedDomains("");
      toast("SSO configuration removed", "info");
      ssoQuery.reload();
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Could not remove SSO", "error");
    } finally {
      setRemoving(false);
    }
  }

  const configured = Boolean(ssoQuery.data?.issuer_url);

  return (
    <Panel
      title="OIDC Single Sign-On"
      subtitle="Authorization Code + PKCE for Okta, Google Workspace, or Microsoft Entra ID."
      action={
        configured ? (
          <Chip className="border-ok-fg/25 bg-ok-bg text-ok-fg">
            {ssoQuery.data?.is_enabled ? "Active" : "Disabled"}
          </Chip>
        ) : undefined
      }
    >
      {ssoQuery.loading ? (
        <SkeletonList rows={3} />
      ) : ssoQuery.error ? (
        <ErrorState message={ssoQuery.error.message} onRetry={ssoQuery.reload} compact />
      ) : (
        <div className="flex flex-col gap-3">
          {error ? (
            <p
              role="alert"
              className="rounded border border-sev-critical-bg bg-sev-critical-bg px-3 py-2 text-sm text-sev-critical-fg"
            >
              {error}
            </p>
          ) : null}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Provider name"
              value={providerName}
              onChange={(e) => setProviderName(e.target.value)}
              placeholder="Okta / Entra ID / Google"
            />
            <Input
              label="Issuer URL"
              type="url"
              mono
              value={issuerUrl}
              onChange={(e) => setIssuerUrl(e.target.value)}
              placeholder="https://acme.okta.com/oauth2/default"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Client ID"
              mono
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
              placeholder="0oa..."
            />
            <Input
              label={ssoQuery.data?.client_secret_configured ? "Client secret (saved)" : "Client secret"}
              type="password"
              value={clientSecret}
              onChange={(e) => setClientSecret(e.target.value)}
              placeholder={ssoQuery.data?.client_secret_configured ? "Leave blank to keep existing" : "Optional for PKCE public client"}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Allowed verified domains"
              mono
              value={allowedDomains}
              onChange={(e) => setAllowedDomains(e.target.value)}
              placeholder="acme.example"
              hint="Must appear under verified Scanning scope domains."
            />
            <Select
              label="Default JIT role"
              value={defaultRole}
              options={SSO_ROLE_OPTIONS}
              onValueChange={setDefaultRole}
            />
          </div>

          <div className="flex flex-col gap-2 border-t border-border pt-3">
            <Toggle
              checked={autoProvision}
              onChange={setAutoProvision}
              label="Auto-provision users on first SSO sign-in"
              description="Creates an active workspace account with the default role above."
            />
            <Toggle
              checked={isEnabled}
              onChange={setIsEnabled}
              label="Enable SSO sign-in for allowed domains"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Button
              variant="primary"
              size="sm"
              busy={saving}
              disabled={!issuerUrl.trim() || !clientId.trim()}
              onClick={() => void save()}
            >
              {configured ? "Save changes" : "Enable OIDC SSO"}
            </Button>
            {configured ? (
              <Button variant="danger" size="sm" onClick={() => setConfirmRemove(true)}>
                Remove SSO
              </Button>
            ) : null}
          </div>
        </div>
      )}

      <ConfirmModal
        open={confirmRemove}
        onClose={() => setConfirmRemove(false)}
        onConfirm={remove}
        title="Remove OIDC SSO configuration?"
        description="Users will still be able to sign in with local credentials, but SSO redirects for your domains will stop."
        confirmLabel="Remove SSO"
        busy={removing}
        destructive
      />
    </Panel>
  );
}

function JiraConfigPanel() {
  const { toast } = useToast();
  const jiraQuery = useQuery<JiraConfig | null>(
    useCallback((signal) => api.integrations.jira.get(signal), []),
    [],
  );

  const [baseUrl, setBaseUrl] = useState("");
  const [userEmail, setUserEmail] = useState("");
  const [apiToken, setApiToken] = useState("");
  const [projectKey, setProjectKey] = useState("SEC");
  const [issueType, setIssueType] = useState("Bug");
  const [isEnabled, setIsEnabled] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const d = jiraQuery.data;
    if (!d || !d.base_url) return;
    setBaseUrl(d.base_url ?? "");
    setUserEmail(d.user_email ?? "");
    setApiToken("");
    setProjectKey(d.project_key ?? "SEC");
    setIssueType(d.issue_type ?? "Bug");
    setIsEnabled(Boolean(d.is_enabled ?? true));
  }, [jiraQuery.data]);

  async function save() {
    setError(null);
    setSaving(true);
    try {
      await api.integrations.jira.save({
        base_url: baseUrl.trim(),
        user_email: userEmail.trim(),
        api_token: apiToken.trim() ? apiToken.trim() : undefined,
        project_key: projectKey.trim().toUpperCase(),
        issue_type: issueType.trim() || "Bug",
        is_enabled: isEnabled,
      });
      setApiToken("");
      toast("Jira Cloud integration saved", "success");
      jiraQuery.reload();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not save Jira settings.");
    } finally {
      setSaving(false);
    }
  }

  async function test() {
    setTesting(true);
    try {
      const res = await api.integrations.jira.test();
      toast(res.detail, "success");
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Jira test failed", "error");
    } finally {
      setTesting(false);
    }
  }

  async function remove() {
    setRemoving(true);
    try {
      await api.integrations.jira.remove();
      setConfirmRemove(false);
      setBaseUrl("");
      setUserEmail("");
      setApiToken("");
      toast("Jira integration disconnected", "info");
      jiraQuery.reload();
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Could not remove Jira", "error");
    } finally {
      setRemoving(false);
    }
  }

  const configured = Boolean(jiraQuery.data?.base_url);

  return (
    <Panel
      title="Jira Cloud export"
      subtitle="Push triaged findings straight into Jira issues and track linked keys."
      action={
        configured ? (
          <Chip className="border-ok-fg/25 bg-ok-bg text-ok-fg">
            {jiraQuery.data?.is_enabled ? "Connected" : "Paused"}
          </Chip>
        ) : undefined
      }
    >
      {jiraQuery.loading ? (
        <SkeletonList rows={3} />
      ) : jiraQuery.error ? (
        <ErrorState message={jiraQuery.error.message} onRetry={jiraQuery.reload} compact />
      ) : (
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
            label="Jira site URL"
            type="url"
            mono
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder="https://your-org.atlassian.net"
          />

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Atlassian account email"
              type="email"
              mono
              value={userEmail}
              onChange={(e) => setUserEmail(e.target.value)}
              placeholder="secops@example.com"
            />
            <Input
              label={jiraQuery.data?.api_token_configured ? "API token (saved)" : "API token"}
              type="password"
              value={apiToken}
              onChange={(e) => setApiToken(e.target.value)}
              placeholder={jiraQuery.data?.api_token_configured ? "Leave blank to keep existing" : "Atlassian API token"}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Project key"
              mono
              value={projectKey}
              onChange={(e) => setProjectKey(e.target.value.toUpperCase())}
              placeholder="SEC"
            />
            <Input
              label="Issue type"
              value={issueType}
              onChange={(e) => setIssueType(e.target.value)}
              placeholder="Bug"
            />
          </div>

          <div className="border-t border-border pt-3">
            <Toggle
              checked={isEnabled}
              onChange={setIsEnabled}
              label="Allow analysts to export findings to Jira"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Button
              variant="primary"
              size="sm"
              busy={saving}
              disabled={!baseUrl.trim() || !userEmail.trim() || !projectKey.trim()}
              onClick={() => void save()}
            >
              {configured ? "Save changes" : "Connect Jira"}
            </Button>
            {configured ? (
              <>
                <Button size="sm" busy={testing} onClick={() => void test()}>
                  Test connection
                </Button>
                <Button variant="danger" size="sm" onClick={() => setConfirmRemove(true)}>
                  Disconnect
                </Button>
              </>
            ) : null}
          </div>
        </div>
      )}

      <ConfirmModal
        open={confirmRemove}
        onClose={() => setConfirmRemove(false)}
        onConfirm={remove}
        title="Disconnect Jira Cloud?"
        description="Existing linked ticket URLs stay on findings, but exporting new findings will stop until reconnected."
        confirmLabel="Disconnect"
        busy={removing}
        destructive
      />
    </Panel>
  );
}
