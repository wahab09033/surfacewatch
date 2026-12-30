"use client";

/**
 * Findings triage queue with ownership, SLA due dates, and comments.
 */

import Link from "next/link";
import { useCallback, useMemo, useState } from "react";

import { AssetLink } from "@/components/app/AssetDrawer";
import { RefreshIcon, SearchIcon, TrashIcon } from "@/components/app/icons";
import {
  RemediationProvenanceNote,
  RemediationSourceChip,
} from "@/components/app/RemediationProvenance";
import { useAuth } from "@/components/providers/AuthProvider";
import { useToast } from "@/components/providers/ToastProvider";
import { Chip, FindingStatusBadge, SeverityBadge } from "@/components/ui/Badge";
import { Button, IconButton } from "@/components/ui/Button";
import { PageHeader, Panel, ProportionBar, StatCard, TelemetryStrip } from "@/components/ui/Card";
import { EmptyState, ErrorState, NoFindingsArt, NoResultsArt } from "@/components/ui/EmptyState";
import { Checkbox, Input, Select, Textarea } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { CveId, Mono } from "@/components/ui/Mono";
import { SkeletonCards, SkeletonStat } from "@/components/ui/Skeleton";
import { Pagination } from "@/components/ui/Table";
import { ApiError, api } from "@/lib/api";
import {
  FINDING_STATUS_LABEL,
  SEVERITY_LABEL,
  cn,
  formatDateTime,
  formatRelative,
  pluralise,
} from "@/lib/format";
import { useDebounced, useQuery } from "@/lib/hooks";
import type {
  Finding,
  FindingComment,
  FindingSort,
  FindingStats,
  FindingStatus,
  Paginated,
  Severity,
  User,
} from "@/lib/types";
import {
  FINDING_STATUSES,
  SEVERITIES,
  isAiRemediation,
  readRemediationProvenance,
} from "@/lib/types";

const PAGE_SIZE = 20;

const SORT_OPTIONS: { value: FindingSort; label: string }[] = [
  { value: "severity", label: "Severity" },
  { value: "cvss", label: "CVSS score" },
  { value: "due_at", label: "Due date" },
  { value: "created", label: "Newest" },
  { value: "last_seen", label: "Recently seen" },
];

const SEVERITY_BAR: Record<Severity, string> = {
  critical: "bg-sev-critical-fg",
  high: "bg-sev-high-fg",
  medium: "bg-sev-medium-fg",
  low: "bg-sev-low-fg",
  info: "bg-sev-info-fg",
};

const OPEN_SET = new Set<FindingStatus>(["open", "triaged", "confirmed"]);

function isFindingOverdue(finding: Finding): boolean {
  if (!finding.due_at || !OPEN_SET.has(finding.status)) return false;
  return new Date(finding.due_at).getTime() < Date.now();
}

export default function FindingsPage() {
  const { user } = useAuth();
  const [severity, setSeverity] = useState<Severity[]>([]);
  const [statuses, setStatuses] = useState<FindingStatus[]>([]);
  const [openOnly, setOpenOnly] = useState(true);
  const [overdueOnly, setOverdueOnly] = useState(false);
  const [assigneeFilter, setAssigneeFilter] = useState("");
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<FindingSort>("severity");
  const [offset, setOffset] = useState(0);
  const [triaging, setTriaging] = useState<Finding | null>(null);

  const debouncedSearch = useDebounced(search);

  const members = useQuery<User[]>(
    useCallback((signal) => api.auth.users(signal), []),
    [],
  );

  const activeMembers = useMemo(
    () => (members.data ?? []).filter((m) => m.is_active),
    [members.data],
  );

  const assigneeFilterOptions = useMemo(
    () => [
      { value: "", label: "All owners" },
      { value: "__unassigned__", label: "Unassigned" },
      ...(user ? [{ value: user.id, label: "Assigned to me" }] : []),
      ...activeMembers
        .filter((m) => m.id !== user?.id)
        .map((m) => ({ value: m.id, label: m.full_name || m.email })),
    ],
    [activeMembers, user],
  );

  const query = useMemo(
    () => ({
      severity: severity.length > 0 ? severity : undefined,
      status: statuses.length > 0 ? statuses : undefined,
      open_only: statuses.length === 0 && openOnly ? true : undefined,
      overdue: overdueOnly ? true : undefined,
      unassigned: assigneeFilter === "__unassigned__" ? true : undefined,
      assignee_id:
        assigneeFilter && assigneeFilter !== "__unassigned__" ? assigneeFilter : undefined,
      search: debouncedSearch.trim() || undefined,
      sort,
      limit: PAGE_SIZE,
      offset,
    }),
    [severity, statuses, openOnly, overdueOnly, assigneeFilter, debouncedSearch, sort, offset],
  );

  const findings = useQuery<Paginated<Finding>>(
    useCallback((signal) => api.findings.list(query, signal), [query]),
    [query],
  );

  const stats = useQuery<FindingStats>(
    useCallback((signal) => api.findings.stats(signal), []),
    [],
  );

  function changeFilter(apply: () => void) {
    apply();
    setOffset(0);
  }

  function toggleSeverity(value: Severity) {
    changeFilter(() =>
      setSeverity((previous) =>
        previous.includes(value) ? previous.filter((s) => s !== value) : [...previous, value],
      ),
    );
  }

  function toggleStatus(value: FindingStatus) {
    changeFilter(() =>
      setStatuses((previous) =>
        previous.includes(value) ? previous.filter((s) => s !== value) : [...previous, value],
      ),
    );
  }

  const filtersActive =
    severity.length > 0 ||
    statuses.length > 0 ||
    Boolean(debouncedSearch.trim()) ||
    !openOnly ||
    overdueOnly ||
    Boolean(assigneeFilter);

  function clearFilters() {
    changeFilter(() => {
      setSeverity([]);
      setStatuses([]);
      setSearch("");
      setOpenOnly(true);
      setOverdueOnly(false);
      setAssigneeFilter("");
    });
  }

  function reloadAll() {
    findings.reload();
    stats.reload();
  }

  const items = findings.data?.items ?? [];
  const total = findings.data?.total ?? 0;

  const segments = SEVERITIES.map((s) => ({
    key: s,
    value: stats.data?.by_severity[s] ?? 0,
    className: SEVERITY_BAR[s],
    label: SEVERITY_LABEL[s],
  }));

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title="Findings"
        description="Everything discovered across your estate, ranked by what matters."
        actions={
          <IconButton
            aria-label="Refresh"
            onClick={reloadAll}
            disabled={findings.refreshing || stats.refreshing}
          >
            <RefreshIcon />
          </IconButton>
        }
      />

      {stats.loading || stats.data ? (
        <TelemetryStrip>
          {stats.loading ? (
            Array.from({ length: 4 }, (_, i) => <SkeletonStat key={i} />)
          ) : stats.data ? (
            <>
              <StatCard
                label="Total findings"
                value={stats.data.total.toLocaleString()}
                numericValue={stats.data.total}
              />
              <StatCard
                label="Open"
                value={stats.data.open.toLocaleString()}
                numericValue={stats.data.open}
                tone={stats.data.open > 0 ? "warn" : "ok"}
                delta={stats.data.total > 0 ? <ProportionBar segments={segments} className="mt-1" /> : undefined}
              />
              <StatCard
                label="Critical"
                value={(stats.data.by_severity.critical ?? 0).toLocaleString()}
                numericValue={stats.data.by_severity.critical ?? 0}
                tone={(stats.data.by_severity.critical ?? 0) > 0 ? "warn" : "neutral"}
                onClick={() => changeFilter(() => setSeverity(["critical"]))}
              />
              <StatCard
                label="Mean CVSS"
                value={stats.data.mean_cvss !== null ? stats.data.mean_cvss.toFixed(1) : "—"}
                numericValue={stats.data.mean_cvss !== null ? stats.data.mean_cvss : undefined}
                decimals={1}
                delta={
                  stats.data.top_cves.length > 0
                    ? `Most frequent: ${stats.data.top_cves[0]?.cve_id ?? "—"}`
                    : "No scored findings"
                }
              />
            </>
          ) : null}
        </TelemetryStrip>
      ) : null}

      <Panel
        title="Triage queue"
        subtitle={
          findings.loading ? undefined : `${total.toLocaleString()} ${pluralise(total, "finding")}`
        }
        flush
      >
        <div className="flex flex-col gap-3 border-b border-border px-3 py-3">
          <div className="flex flex-wrap items-end gap-2">
            <Input
              aria-label="Search findings"
              placeholder="Search title or description…"
              value={search}
              onChange={(event) => changeFilter(() => setSearch(event.target.value))}
              leading={<SearchIcon />}
              wrapperClassName="min-w-[220px] flex-1"
            />
            <Select
              aria-label="Filter by owner"
              value={assigneeFilter}
              options={assigneeFilterOptions}
              onValueChange={(value) => changeFilter(() => setAssigneeFilter(value))}
              wrapperClassName="w-[180px]"
            />
            <Select
              aria-label="Sort findings"
              value={sort}
              options={SORT_OPTIONS}
              onValueChange={(value) => changeFilter(() => setSort(value))}
              wrapperClassName="w-[170px]"
            />
            {filtersActive ? (
              <Button variant="ghost" onClick={clearFilters}>
                Clear
              </Button>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {SEVERITIES.map((value) => {
              const active = severity.includes(value);
              return (
                <button
                  key={value}
                  type="button"
                  onClick={() => toggleSeverity(value)}
                  aria-pressed={active}
                  className={cn("rounded transition-opacity", !active && "opacity-55 hover:opacity-100")}
                >
                  <SeverityBadge severity={value} />
                </button>
              );
            })}

            <span className="mx-1 h-4 w-px bg-border" aria-hidden="true" />

            {FINDING_STATUSES.map((value) => {
              const active = statuses.includes(value);
              return (
                <button
                  key={value}
                  type="button"
                  onClick={() => toggleStatus(value)}
                  aria-pressed={active}
                  className={cn("rounded transition-opacity", !active && "opacity-55 hover:opacity-100")}
                >
                  <FindingStatusBadge status={value} />
                </button>
              );
            })}

            <div className="ml-auto flex items-center gap-3">
              <Checkbox
                checked={overdueOnly}
                onChange={(checked) => changeFilter(() => setOverdueOnly(checked))}
                label="Overdue SLA"
              />
              {statuses.length === 0 ? (
                <Checkbox
                  checked={openOnly}
                  onChange={(checked) => changeFilter(() => setOpenOnly(checked))}
                  label="Open only"
                />
              ) : null}
            </div>
          </div>
        </div>

        {findings.loading ? (
          <div className="p-4">
            <SkeletonCards count={5} />
          </div>
        ) : findings.error ? (
          <ErrorState message={findings.error.message} onRetry={findings.reload} />
        ) : items.length === 0 ? (
          filtersActive ? (
            <EmptyState
              illustration={<NoResultsArt />}
              title="No findings match these filters"
              description="Try widening the severity selection or clearing the search."
              action={<Button onClick={clearFilters}>Clear filters</Button>}
            />
          ) : (
            <EmptyState
              illustration={<NoFindingsArt />}
              title="No findings"
              description="Nothing has been reported against your assets. Run a scan to check again."
              action={
                <Link
                  href="/scan"
                  className="inline-flex h-8 items-center rounded border border-border bg-bg px-3 text-sm font-medium text-text transition-colors hover:bg-surface"
                >
                  Run a scan
                </Link>
              }
            />
          )
        ) : (
          <>
            <ul className="flex flex-col gap-3 p-3">
              {items.map((finding) => (
                <li key={finding.id}>
                  <FindingCard finding={finding} onTriage={() => setTriaging(finding)} />
                </li>
              ))}
            </ul>
            <Pagination
              total={total}
              limit={PAGE_SIZE}
              offset={offset}
              onOffsetChange={setOffset}
            />
          </>
        )}
      </Panel>

      <TriageModal
        finding={triaging}
        members={activeMembers}
        onClose={() => setTriaging(null)}
        onSaved={() => {
          setTriaging(null);
          reloadAll();
        }}
        onCommentChange={() => {
          findings.reload();
        }}
      />
    </div>
  );
}

function FindingCard({ finding, onTriage }: { finding: Finding; onTriage: () => void }) {
  const provenance = finding.remediation ? readRemediationProvenance(finding.evidence) : null;
  const overdue = isFindingOverdue(finding);

  return (
    <article className="rounded-lg border border-border bg-bg p-4 transition-colors hover:border-border-strong">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={finding.severity} />
        <FindingStatusBadge status={finding.status} />
        {finding.cve_id ? <CveId value={finding.cve_id} /> : null}
        {finding.cvss_score !== null ? (
          <Mono muted className="text-xs">
            CVSS {finding.cvss_score.toFixed(1)}
          </Mono>
        ) : null}
        {finding.source ? <Chip>{finding.source}</Chip> : null}
        {provenance ? <RemediationSourceChip provenance={provenance} /> : null}
        {finding.external_ticket_key ? (
          finding.external_ticket_url ? (
            <a
              href={finding.external_ticket_url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center rounded border border-accent-subtle bg-accent-subtle px-1.5 py-0.5 font-mono text-xs font-medium text-accent hover:underline"
            >
              Jira: {finding.external_ticket_key}
            </a>
          ) : (
            <Chip>{finding.external_ticket_key}</Chip>
          )
        ) : null}
        {finding.due_at ? (
          <Chip
            className={
              overdue ? "border-sev-critical-bg bg-sev-critical-bg text-sev-critical-fg" : undefined
            }
          >
            {overdue ? "Overdue: " : "Due "}
            {new Date(finding.due_at).toLocaleDateString()}
          </Chip>
        ) : null}
        <span
          className="ml-auto whitespace-nowrap text-xs text-muted"
          title={formatDateTime(finding.created_at)}
        >
          {formatRelative(finding.created_at)}
        </span>
      </div>

      <h3 className="mt-2.5 text-sm font-medium leading-snug text-text">{finding.title}</h3>

      {finding.description ? (
        <p className="mt-1.5 line-clamp-2 text-sm leading-relaxed text-muted">{finding.description}</p>
      ) : null}

      <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2">
        {finding.asset_id && finding.asset_hostname ? (
          <AssetLink assetId={finding.asset_id} hostname={finding.asset_hostname} />
        ) : finding.asset_hostname ? (
          <Mono muted>{finding.asset_hostname}</Mono>
        ) : (
          <span className="text-xs text-muted">Not tied to an asset</span>
        )}

        {finding.assignee_email ? (
          <Chip>Owner: {finding.assignee_name || finding.assignee_email}</Chip>
        ) : null}

        <div className="ml-auto flex items-center gap-2">
          {finding.comment_count > 0 ? (
            <Chip>
              {finding.comment_count} {pluralise(finding.comment_count, "comment")}
            </Chip>
          ) : null}
          {finding.references.length > 0 ? (
            <Mono muted className="text-xs">
              {finding.references.length} {pluralise(finding.references.length, "reference")}
            </Mono>
          ) : null}
          <Button size="sm" onClick={onTriage}>
            Triage
          </Button>
        </div>
      </div>
    </article>
  );
}

const STATUS_OPTIONS = FINDING_STATUSES.map((status) => ({
  value: status,
  label: FINDING_STATUS_LABEL[status],
}));

const SEVERITY_OPTIONS = SEVERITIES.map((severity) => ({
  value: severity,
  label: SEVERITY_LABEL[severity],
}));

function TriageModal({
  finding,
  members,
  onClose,
  onSaved,
  onCommentChange,
}: {
  finding: Finding | null;
  members: User[];
  onClose: () => void;
  onSaved: () => void;
  onCommentChange: () => void;
}) {
  const { user, hasRole } = useAuth();
  const { toast } = useToast();
  const [status, setStatus] = useState<FindingStatus>("open");
  const [severity, setSeverity] = useState<Severity>("info");
  const [assigneeId, setAssigneeId] = useState<string>("");
  const [dueDate, setDueDate] = useState<string>("");
  const [remediation, setRemediation] = useState("");
  const [notes, setNotes] = useState("");
  const [commentBody, setCommentBody] = useState("");
  const [postingComment, setPostingComment] = useState(false);
  const [exportingJira, setExportingJira] = useState(false);
  const [ticketKey, setTicketKey] = useState<string | null>(null);
  const [ticketUrl, setTicketUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const provenance = finding?.remediation ? readRemediationProvenance(finding.evidence) : null;

  const [seededId, setSeededId] = useState<string | null>(null);
  if (finding && finding.id !== seededId) {
    setSeededId(finding.id);
    setStatus(finding.status);
    setSeverity(finding.severity);
    setAssigneeId(finding.assignee_id ?? "");
    setDueDate(finding.due_at ? finding.due_at.slice(0, 10) : "");
    setRemediation(finding.remediation ?? "");
    setNotes(typeof finding.evidence?.analyst_notes === "string" ? finding.evidence.analyst_notes : "");
    setTicketKey(finding.external_ticket_key ?? null);
    setTicketUrl(finding.external_ticket_url ?? null);
    setCommentBody("");
    setError(null);
  }
  if (!finding && seededId !== null) {
    setSeededId(null);
  }

  const comments = useQuery<FindingComment[]>(
    useCallback(
      (signal) =>
        finding ? api.findings.comments.list(finding.id, signal) : Promise.resolve([]),
      [finding],
    ),
    [finding?.id],
  );

  const assigneeOptions = useMemo(
    () => [
      { value: "", label: "Unassigned" },
      ...members.map((m) => ({
        value: m.id,
        label: m.full_name ? `${m.full_name} (${m.email})` : m.email,
      })),
    ],
    [members],
  );

  async function save() {
    if (!finding) return;
    setBusy(true);
    setError(null);
    try {
      await api.findings.update(finding.id, {
        status,
        severity,
        assignee_id: assigneeId || null,
        due_at: dueDate ? `${dueDate}T23:59:59Z` : null,
        remediation: remediation.trim() || undefined,
        notes: notes.trim() || undefined,
      });
      toast("Finding updated", "success");
      onSaved();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Could not update that finding.");
    } finally {
      setBusy(false);
    }
  }

  async function addComment() {
    if (!finding || !commentBody.trim()) return;
    setPostingComment(true);
    try {
      await api.findings.comments.create(finding.id, commentBody.trim());
      setCommentBody("");
      comments.reload();
      onCommentChange();
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Could not post comment", "error");
    } finally {
      setPostingComment(false);
    }
  }

  async function removeComment(commentId: string) {
    if (!finding) return;
    try {
      await api.findings.comments.remove(finding.id, commentId);
      comments.reload();
      onCommentChange();
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Could not delete comment", "error");
    }
  }

  async function exportJira(force = false) {
    if (!finding) return;
    setExportingJira(true);
    try {
      const updated = await api.findings.exportToJira(finding.id, force);
      setTicketKey(updated.external_ticket_key ?? null);
      setTicketUrl(updated.external_ticket_url ?? null);
      toast(`Exported to Jira (${updated.external_ticket_key})`, "success");
      onCommentChange();
    } catch (caught) {
      toast(caught instanceof ApiError ? caught.message : "Could not export finding to Jira", "error");
    } finally {
      setExportingJira(false);
    }
  }

  return (
    <Modal
      open={finding !== null}
      onClose={onClose}
      title="Triage finding"
      description={finding?.title}
      size="lg"
      footer={
        <>
          <Button onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="primary" onClick={() => void save()} busy={busy}>
            Save
          </Button>
        </>
      }
    >
      {finding ? (
        <div className="flex max-h-[70vh] flex-col gap-4 overflow-y-auto pr-1">
          {error ? (
            <p
              role="alert"
              className="rounded border border-sev-critical-bg bg-sev-critical-bg px-3 py-2 text-sm text-sev-critical-fg"
            >
              {error}
            </p>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            {finding.cve_id ? <CveId value={finding.cve_id} /> : null}
            {finding.cvss_score !== null ? (
              <Mono muted className="text-xs">
                CVSS {finding.cvss_score.toFixed(1)}
              </Mono>
            ) : null}
            {finding.cvss_vector ? (
              <Mono muted truncate className="text-xs">
                {finding.cvss_vector}
              </Mono>
            ) : null}
          </div>

          {finding.description ? (
            <div>
              <h4 className="text-xs font-medium uppercase tracking-wide text-muted">Description</h4>
              <p className="mt-1.5 max-h-36 overflow-y-auto whitespace-pre-wrap text-sm leading-relaxed text-text">
                {finding.description}
              </p>
            </div>
          ) : null}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Select
              label="Status"
              value={status}
              options={STATUS_OPTIONS}
              onValueChange={setStatus}
            />
            <Select
              label="Severity"
              value={severity}
              options={SEVERITY_OPTIONS}
              onValueChange={setSeverity}
              hint={
                severity !== finding.severity
                  ? `Overriding the scanner's ${SEVERITY_LABEL[finding.severity].toLowerCase()} rating`
                  : undefined
              }
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Select
              label="Assignee"
              value={assigneeId}
              options={assigneeOptions}
              onValueChange={setAssigneeId}
            />
            <Input
              label="SLA due date"
              type="date"
              value={dueDate}
              onChange={(e) => setDueDate(e.target.value)}
            />
          </div>

          <div className="flex flex-col gap-2">
            {provenance ? <RemediationProvenanceNote provenance={provenance} /> : null}
            <Textarea
              label="Remediation"
              value={remediation}
              onChange={(event) => setRemediation(event.target.value)}
              rows={provenance ? 6 : 3}
              placeholder="How this should be fixed"
              hint={
                provenance && isAiRemediation(provenance.source)
                  ? "Editing this replaces the generated text, and the finding is re-attributed to you."
                  : undefined
              }
            />
          </div>

          <Textarea
            label="Analyst notes"
            value={notes}
            onChange={(event) => setNotes(event.target.value)}
            rows={2}
            placeholder="Context for whoever picks this up next"
          />

          <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-surface px-3 py-2">
            <div className="flex items-center gap-2 text-xs">
              <span className="font-medium text-text">Issue tracking:</span>
              {ticketKey ? (
                ticketUrl ? (
                  <a
                    href={ticketUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-mono text-accent underline underline-offset-2"
                  >
                    {ticketKey}
                  </a>
                ) : (
                  <Mono>{ticketKey}</Mono>
                )
              ) : (
                <span className="text-muted">Not linked to Jira</span>
              )}
            </div>
            {hasRole("analyst") ? (
              <Button
                size="sm"
                variant={ticketKey ? "ghost" : "secondary"}
                busy={exportingJira}
                onClick={() => void exportJira(Boolean(ticketKey))}
              >
                {ticketKey ? "Create new Jira issue" : "Export to Jira"}
              </Button>
            ) : null}
          </div>

          <div className="border-t border-border pt-3">
            <h4 className="text-xs font-medium uppercase tracking-wide text-muted">
              Discussion ({comments.data?.length ?? finding.comment_count})
            </h4>

            <div className="mt-2 flex flex-col gap-2">
              {comments.data && comments.data.length > 0 ? (
                comments.data.map((comment) => {
                  const canDelete = comment.author_id === user?.id || hasRole("admin");
                  return (
                    <div
                      key={comment.id}
                      className="rounded border border-border bg-surface px-3 py-2"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs text-muted">
                        <span className="font-medium text-text">
                          {comment.author_name || comment.author_email || "Former member"}
                        </span>
                        <div className="flex items-center gap-2">
                          <span>{formatRelative(comment.created_at)}</span>
                          {canDelete ? (
                            <IconButton
                              aria-label="Delete comment"
                              size="sm"
                              onClick={() => void removeComment(comment.id)}
                            >
                              <TrashIcon />
                            </IconButton>
                          ) : null}
                        </div>
                      </div>
                      <p className="mt-1 whitespace-pre-wrap text-sm text-text">{comment.body}</p>
                    </div>
                  );
                })
              ) : (
                <p className="text-xs text-muted">No comments yet.</p>
              )}

              <div className="mt-1 flex gap-2">
                <Input
                  aria-label="Add comment"
                  value={commentBody}
                  onChange={(e) => setCommentBody(e.target.value)}
                  placeholder="Add an update or remediation handoff note…"
                  wrapperClassName="flex-1"
                />
                <Button
                  size="sm"
                  onClick={() => void addComment()}
                  busy={postingComment}
                  disabled={!commentBody.trim()}
                >
                  Post
                </Button>
              </div>
            </div>
          </div>

          {finding.references.length > 0 ? (
            <div>
              <h4 className="text-xs font-medium uppercase tracking-wide text-muted">References</h4>
              <ul className="mt-1.5 flex flex-col gap-1">
                {finding.references.map((reference) => (
                  <li key={reference}>
                    <a
                      href={reference}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="break-all font-mono text-xs text-muted underline decoration-border underline-offset-2 hover:text-text hover:decoration-accent"
                    >
                      {reference}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ) : null}
    </Modal>
  );
}
