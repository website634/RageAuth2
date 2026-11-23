"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { HiArrowPath, HiArrowTopRightOnSquare } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { PlainAdminPage } from "../../components/plain-admin-page";
import { errorMessage, v2ApiFetch } from "../api";
import { EmptyState, ErrorNotice, Metric, Section, Status, formatDate, shortId } from "../components";
import type { OverviewResponse } from "../types";

export default function Page() {
  const application = useApplication();
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await v2ApiFetch<OverviewResponse>(application.id, "/overview"));
    } catch (reason) {
      setError(errorMessage(reason, "Failed to load the V2 overview"));
    } finally {
      setLoading(false);
    }
  }, [application.id]);

  useEffect(() => {
    void load();
  }, [load]);

  return <PlainAdminPage title="V2 Overview">
      <div className="mb-4 flex items-center justify-between gap-3">
        <p className="text-sm text-[rgb(var(--rage-muted))]">Independent V2 runtime activity and security posture.</p>
        <Button type="button" variant="secondary" onClick={() => void load()} disabled={loading}>
          <HiArrowPath className="mr-2 h-4 w-4" />
          Refresh
        </Button>
      </div>
      {error && <div className="mb-4"><ErrorNotice message={error} /></div>}
      {loading && !data ? <div className="flex min-h-64 items-center justify-center"><Spinner size="lg" /></div> : null}
      {data && <div className="space-y-5">
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
            <Metric label="Online now" value={data.counts.online_sessions} tone={data.counts.online_sessions > 0 ? "good" : "neutral"} />
            <Metric label="Active sessions" value={data.counts.sessions} />
            <Metric label="Bound devices" value={data.counts.device_bindings} />
            <Metric label="Inventories" value={data.counts.inventories} />
            <Metric label="Security alerts" value={data.security.summary.warning + data.security.summary.critical} tone={data.security.summary.critical > 0 ? "critical" : data.security.summary.warning > 0 ? "warning" : "good"} />
          </div>

          <Section title="Loader availability" action={<Link href="/app/admin/v2/loader" className="inline-flex items-center text-sm font-medium text-primary-color">Manage <HiArrowTopRightOnSquare className="ml-1 h-4 w-4" /></Link>}>
            <div className="grid gap-4 p-4 md:grid-cols-[13rem_1fr_auto] md:items-center">
              <Status label={data.loader.status === "online" ? "Online" : "Update mode"} tone={data.loader.status === "online" ? "good" : "warning"} />
              <div className="min-w-0">
                <div className="font-medium">{data.loader.title || "No title set"}</div>
                <div className="mt-1 whitespace-pre-wrap text-sm text-[rgb(var(--rage-muted))]">{data.loader.message || "No message set"}</div>
              </div>
              <div className="text-xs text-[rgb(var(--rage-muted))]">Revision {data.loader.revision}</div>
            </div>
          </Section>

          <div className="grid gap-5 xl:grid-cols-2">
            <Section title="Recent V2 sessions" action={<Link href="/app/admin/v2/sessions" className="text-sm font-medium text-primary-color">View all</Link>}>
              {data.recent_sessions.length === 0 ? <EmptyState>No V2 sessions have been created.</EmptyState> : <Table>
                  <TableHeader><TableRow><TableHead>User</TableHead><TableHead>Presence</TableHead><TableHead>Loader</TableHead><TableHead>Started</TableHead></TableRow></TableHeader>
                  <TableBody>{data.recent_sessions.map(session => <TableRow key={session.session_id}>
                      <TableCell><Link className="font-medium text-primary-color" href={`/app/admin/v2/devices/${encodeURIComponent(session.user_id)}`}>{session.user_id}</Link></TableCell>
                      <TableCell><Status label={session.online ? "Online" : "Offline"} tone={session.online ? "good" : "neutral"} /></TableCell>
                      <TableCell className="font-mono text-xs">{session.loader_version}</TableCell>
                      <TableCell className="whitespace-nowrap text-xs">{formatDate(session.created_at)}</TableCell>
                    </TableRow>)}</TableBody>
                </Table>}
            </Section>

            <Section title="Recent maintenance commands" action={<Link href="/app/admin/v2/maintenance" className="text-sm font-medium text-primary-color">View all</Link>}>
              {data.recent_commands.length === 0 ? <EmptyState>No maintenance commands have been issued.</EmptyState> : <Table>
                  <TableHeader><TableRow><TableHead>User</TableHead><TableHead>State</TableHead><TableHead>Command</TableHead><TableHead>Created</TableHead></TableRow></TableHeader>
                  <TableBody>{data.recent_commands.map(command => <TableRow key={command.command_id}>
                      <TableCell className="font-medium">{command.user_id}</TableCell>
                      <TableCell><Status label={command.state} tone={command.state === "failed" ? "critical" : command.state === "scheduled" ? "good" : command.state === "pending" || command.state === "delivered" ? "warning" : "neutral"} /></TableCell>
                      <TableCell className="font-mono text-xs">{shortId(command.command_id)}</TableCell>
                      <TableCell className="whitespace-nowrap text-xs">{formatDate(command.created_at)}</TableCell>
                    </TableRow>)}</TableBody>
                </Table>}
            </Section>
          </div>

          <Section title={`Security events, last ${data.security.summary.window_minutes} minutes`} action={<Link href="/app/admin/v2/security" className="text-sm font-medium text-primary-color">Inspect events</Link>}>
            <div className="grid gap-3 p-4 sm:grid-cols-3">
              <Metric label="Total events" value={data.security.summary.total} />
              <Metric label="Warnings" value={data.security.summary.warning} tone={data.security.summary.warning > 0 ? "warning" : "good"} />
              <Metric label="Critical" value={data.security.summary.critical} tone={data.security.summary.critical > 0 ? "critical" : "good"} />
            </div>
          </Section>
        </div>}
    </PlainAdminPage>;
}
