"use client";

import { useCallback, useMemo, useState } from "react";

import { RefreshIcon } from "@/components/app/icons";
import { useAuth } from "@/components/providers/AuthProvider";
import { Chip } from "@/components/ui/Badge";
import { IconButton } from "@/components/ui/Button";
import { PageHeader, Panel } from "@/components/ui/Card";
import { EmptyState, ErrorState } from "@/components/ui/EmptyState";
import { Select } from "@/components/ui/Input";
import { Mono } from "@/components/ui/Mono";
import { SkeletonList } from "@/components/ui/Skeleton";
import { Pagination, TBody, TD, TH, THead, TR, TableWrap } from "@/components/ui/Table";
import { api } from "@/lib/api";
import { formatDateTime, formatRelative, pluralise } from "@/lib/format";
import { useQuery } from "@/lib/hooks";
import type { AuditLogEntry, Paginated } from "@/lib/types";

const PAGE_SIZE = 30;

const ACTION_FILTERS = [
  { value: "", label: "All categories" },
  { value: "auth.*", label: "Authentication & MFA" },
  { value: "api_key.*", label: "API keys" },
  { value: "team.*", label: "Team & invitations" },
  { value: "alert.*", label: "Alert channels" },
  { value: "domain.*", label: "Verified domains" },
  { value: "scan.*", label: "Scans" },
  { value: "schedule.*", label: "Schedules" },
  { value: "finding.*", label: "Findings" },
  { value: "asset.*", label: "Assets" },
  { value: "report.*", label: "Reports" },
];

export default function AuditPage() {
  const { hasRole } = useAuth();
  const [actionFilter, setActionFilter] = useState("");
  const [offset, setOffset] = useState(0);

  const isAdmin = hasRole("admin");

  const query = useMemo(
    () => ({
      action: actionFilter || undefined,
      limit: PAGE_SIZE,
      offset,
    }),
    [actionFilter, offset],
  );

  const logs = useQuery<Paginated<AuditLogEntry>>(
    useCallback(
      (signal) =>
        isAdmin
          ? api.audit.list(query, signal)
          : Promise.resolve({ items: [], total: 0, limit: PAGE_SIZE, offset: 0 }),
      [isAdmin, query],
    ),
    [isAdmin, query],
  );

  if (!isAdmin) {
    return (
      <div className="flex flex-col gap-4">
        <PageHeader
          title="Audit log"
          description="Security and administrative actions across your organisation."
        />
        <Panel title="Access restricted">
          <p className="text-sm text-muted">
            Audit logs contain administrative and IP metadata and require an Admin or Owner role.
          </p>
        </Panel>
      </div>
    );
  }

  const items = logs.data?.items ?? [];
  const total = logs.data?.total ?? 0;

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title="Audit log"
        description="Append-only record of authentication, API keys, permissions, domains, alerts, and triage changes."
        actions={
          <IconButton aria-label="Refresh audit log" onClick={logs.reload} disabled={logs.refreshing}>
            <RefreshIcon />
          </IconButton>
        }
      />

      <Panel
        title="Events"
        subtitle={logs.loading ? undefined : `${total.toLocaleString()} ${pluralise(total, "event")}`}
        action={
          <Select
            aria-label="Filter by category"
            value={actionFilter}
            options={ACTION_FILTERS}
            onValueChange={(value) => {
              setActionFilter(value);
              setOffset(0);
            }}
            wrapperClassName="w-[210px]"
          />
        }
        flush
      >
        {logs.loading ? (
          <div className="p-4">
            <SkeletonList rows={6} />
          </div>
        ) : logs.error ? (
          <ErrorState message={logs.error.message} onRetry={logs.reload} />
        ) : items.length === 0 ? (
          <EmptyState
            title="No audit events match this filter"
            description="Administrative and security actions will appear here as your team works."
          />
        ) : (
          <>
            <TableWrap>
              <THead>
                <TR>
                  <TH width="150px">When</TH>
                  <TH>Actor</TH>
                  <TH width="200px">Action</TH>
                  <TH width="160px">Resource</TH>
                  <TH>Details</TH>
                  <TH width="130px" align="right">
                    IP
                  </TH>
                </TR>
              </THead>
              <TBody>
                {items.map((entry) => {
                  const detailSummary = Object.entries(entry.details ?? {})
                    .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(",") : String(v)}`)
                    .join(" · ");
                  return (
                    <TR key={entry.id}>
                      <TD>
                        <span
                          className="whitespace-nowrap text-xs text-muted"
                          title={formatDateTime(entry.created_at)}
                        >
                          {formatRelative(entry.created_at)}
                        </span>
                      </TD>
                      <TD>
                        <div className="flex flex-col gap-0.5">
                          <span className="text-sm text-text">{entry.actor_email ?? "System"}</span>
                          {entry.actor_type === "api_key" ? (
                            <span className="text-xs text-muted">via API key</span>
                          ) : null}
                        </div>
                      </TD>
                      <TD>
                        <Chip>
                          <Mono className="text-xs">{entry.action}</Mono>
                        </Chip>
                      </TD>
                      <TD>
                        <span className="text-xs text-text">{entry.resource_type}</span>
                        {entry.resource_id ? (
                          <Mono muted className="block text-xs">
                            {entry.resource_id.slice(0, 8)}
                          </Mono>
                        ) : null}
                      </TD>
                      <TD>
                        <span className="line-clamp-2 text-xs text-muted" title={detailSummary}>
                          {detailSummary || "—"}
                        </span>
                      </TD>
                      <TD align="right">
                        <Mono muted className="text-xs">
                          {entry.ip_address ?? "—"}
                        </Mono>
                      </TD>
                    </TR>
                  );
                })}
              </TBody>
            </TableWrap>
            <Pagination
              total={total}
              limit={PAGE_SIZE}
              offset={offset}
              onOffsetChange={setOffset}
            />
          </>
        )}
      </Panel>
    </div>
  );
}
