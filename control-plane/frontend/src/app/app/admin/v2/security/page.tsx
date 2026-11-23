"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { HiArrowPath, HiMagnifyingGlass } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { PlainAdminPage } from "../../components/plain-admin-page";
import { errorMessage, v2ApiFetch } from "../api";
import { EmptyState, ErrorNotice, Metric, Section, Status, formatDate, shortId } from "../components";
import type { SecurityEvent, SecurityResponse } from "../types";

type SeverityFilter = "all" | SecurityEvent["severity"];

function countCodes(byCode: Record<string, number>, predicate: (code: string) => boolean) {
  return Object.entries(byCode).reduce((total, [code, count]) => total + (predicate(code) ? count : 0), 0);
}

export default function Page() {
  const application = useApplication();
  const [data, setData] = useState<SecurityResponse | null>(null);
  const [windowMinutes, setWindowMinutes] = useState("60");
  const [severity, setSeverity] = useState<SeverityFilter>("all");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await v2ApiFetch<SecurityResponse>(application.id, `/security-events?limit=200&minutes=${windowMinutes}`));
    } catch (reason) {
      setError(errorMessage(reason, "Failed to load V2 security events"));
    } finally {
      setLoading(false);
    }
  }, [application.id, windowMinutes]);

  useEffect(() => {
    void load();
  }, [load]);

  const visible = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return (data?.events ?? []).filter(event => {
      if (severity !== "all" && event.severity !== severity) {
        return false;
      }
      return !normalized || [event.code, event.message, event.type, event.userId ?? "", event.requestId ?? "", event.ipAddress, event.path, event.hardwareHash ?? "", event.gpuHardwareHash ?? ""].some(value => value.toLowerCase().includes(normalized));
    });
  }, [data, query, severity]);

  const byCode = data?.summary.by_code ?? {};
  const replayAttempts = countCodes(byCode, code => code.includes("replay"));
  const gpuMismatches = countCodes(byCode, code => code.includes("gpu_hwid_mismatch"));
  const hwidMismatches = countCodes(byCode, code => code.includes("hwid_mismatch") && !code.includes("gpu_hwid"));
  const invalidSignatures = countCodes(byCode, code => code.includes("signature_invalid"));

  return <PlainAdminPage title="V2 Security">
      <div className="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-6">
        <Metric label="Events" value={data?.summary.total ?? 0} />
        <Metric label="Critical" value={data?.summary.critical ?? 0} tone={(data?.summary.critical ?? 0) > 0 ? "critical" : "good"} />
        <Metric label="Warnings" value={data?.summary.warning ?? 0} tone={(data?.summary.warning ?? 0) > 0 ? "warning" : "good"} />
        <Metric label="Replay attempts" value={replayAttempts} tone={replayAttempts > 0 ? "critical" : "good"} />
        <Metric label="HWID / GPU mismatch" value={`${hwidMismatches} / ${gpuMismatches}`} tone={hwidMismatches + gpuMismatches > 0 ? "warning" : "good"} />
        <Metric label="Invalid signatures" value={invalidSignatures} tone={invalidSignatures > 0 ? "critical" : "good"} />
      </div>
      <div className="mb-4 flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
        <div className="flex flex-col gap-3 sm:flex-row">
          <div className="relative w-full sm:w-80">
            <HiMagnifyingGlass className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[rgb(var(--rage-muted))]" />
            <Input value={query} onChange={event => setQuery(event.target.value)} className="pl-9" placeholder="Search code, user, request, or hash" aria-label="Search security events" />
          </div>
          <Select value={severity} onValueChange={value => setSeverity(value as SeverityFilter)}><SelectTrigger className="w-full sm:w-40"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="all">All severities</SelectItem><SelectItem value="critical">Critical</SelectItem><SelectItem value="warning">Warning</SelectItem><SelectItem value="info">Info</SelectItem></SelectContent></Select>
          <Select value={windowMinutes} onValueChange={setWindowMinutes}><SelectTrigger className="w-full sm:w-44"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="60">Last hour</SelectItem><SelectItem value="360">Last 6 hours</SelectItem><SelectItem value="1440">Last 24 hours</SelectItem><SelectItem value="10080">Last 7 days</SelectItem></SelectContent></Select>
        </div>
        <Button type="button" variant="secondary" onClick={() => void load()} disabled={loading}><HiArrowPath className="mr-2 h-4 w-4" />Refresh</Button>
      </div>
      {error && <div className="mb-4"><ErrorNotice message={error} /></div>}
      <Section title="Security and audit events">
        {loading && !data ? <div className="flex min-h-56 items-center justify-center"><Spinner size="lg" /></div> : visible.length === 0 ? <EmptyState>{data?.events.length ? "No events match these filters." : "No V2 security events are retained."}</EmptyState> : <Table>
            <TableHeader><TableRow><TableHead>Time / severity</TableHead><TableHead>Event</TableHead><TableHead>Request</TableHead><TableHead>Identity signals</TableHead><TableHead>Metadata</TableHead></TableRow></TableHeader>
            <TableBody>{visible.map(event => <TableRow key={event.id}>
                <TableCell className="min-w-44 align-top"><Status label={event.severity} tone={event.severity === "critical" ? "critical" : event.severity === "warning" ? "warning" : "neutral"} /><div className="mt-1 whitespace-nowrap text-xs text-[rgb(var(--rage-muted))]">{formatDate(event.created_at)}</div></TableCell>
                <TableCell className="min-w-72 align-top"><div className="font-mono text-xs font-semibold">{event.code}</div><div className="mt-1 text-sm">{event.message}</div><div className="mt-1 text-xs text-[rgb(var(--rage-muted))]">{event.type}</div></TableCell>
                <TableCell className="min-w-64 align-top font-mono text-xs"><div>{event.method} {event.path}</div><div className="mt-1 text-[rgb(var(--rage-muted))]">Status {event.statusCode ?? "n/a"}{event.durationMs !== undefined ? `, ${event.durationMs} ms` : ""}</div><div className="mt-1" title={event.requestId}>Request {shortId(event.requestId, 18)}</div><div className="mt-1" title={event.ipAddress}>IP {shortId(event.ipAddress, 18)}</div></TableCell>
                <TableCell className="min-w-56 align-top font-mono text-xs"><div>User {event.userId ?? "None"}</div><div className="mt-1" title={event.hardwareHash}>HW {shortId(event.hardwareHash, 16)}</div><div className="mt-1" title={event.gpuHardwareHash}>GPU {shortId(event.gpuHardwareHash, 16)}</div><div className="mt-1" title={event.sessionHash}>Session {shortId(event.sessionHash, 16)}</div><div className="mt-1" title={event.licenseHash}>License {shortId(event.licenseHash, 16)}</div></TableCell>
                <TableCell className="min-w-64 max-w-md align-top"><pre className="whitespace-pre-wrap break-all font-mono text-xs text-[rgb(var(--rage-muted))]">{event.metadata ? JSON.stringify(event.metadata, null, 2) : "None"}</pre></TableCell>
              </TableRow>)}</TableBody>
          </Table>}
      </Section>
    </PlainAdminPage>;
}
