"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { HiArrowPath, HiMagnifyingGlass } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { PlainAdminPage } from "../../components/plain-admin-page";
import { ApprovalDialog } from "../approval-dialog";
import { errorMessage, v2ApiFetch } from "../api";
import { EmptyState, ErrorNotice, Metric, Section, Status, formatDate, shortId } from "../components";
import type { ApprovalCredentials, SessionsResponse, V2Session } from "../types";

type PresenceFilter = "all" | "online" | "offline";

export default function Page() {
  const application = useApplication();
  const [sessions, setSessions] = useState<V2Session[]>([]);
  const [query, setQuery] = useState("");
  const [presence, setPresence] = useState<PresenceFilter>("all");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await v2ApiFetch<SessionsResponse>(application.id, "/sessions?limit=500");
      setSessions(response.sessions);
    } catch (reason) {
      setError(errorMessage(reason, "Failed to load V2 sessions"));
    } finally {
      setLoading(false);
    }
  }, [application.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const visible = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return sessions.filter(session => {
      if (presence !== "all" && session.online !== (presence === "online")) {
        return false;
      }
      return !normalized || [session.user_id, session.ip_address, session.loader_version, session.session_id, session.hardware_id_hash, session.gpu_hardware_id_hash, session.device_key_id ?? ""].some(value => value.toLowerCase().includes(normalized));
    });
  }, [presence, query, sessions]);

  async function revoke(session: V2Session, credentials: ApprovalCredentials) {
    await v2ApiFetch(application.id, `/sessions/${session.session_id}/revoke`, {
      method: "POST",
      body: JSON.stringify(credentials)
    });
    setNotice(`Session ${shortId(session.session_id)} was revoked.`);
    await load();
  }

  const online = sessions.filter(session => session.online).length;
  const attested = sessions.filter(session => session.device_attestation.assurance === "tpm2" || session.device_attestation.assurance === "vbs").length;

  return <PlainAdminPage title="V2 Sessions">
      <div className="mb-4 grid gap-3 sm:grid-cols-3">
        <Metric label="Current sessions" value={sessions.length} />
        <Metric label="Online now" value={online} tone={online > 0 ? "good" : "neutral"} />
        <Metric label="Attested sessions" value={attested} />
      </div>
      <div className="mb-4 flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
        <div className="flex flex-col gap-3 sm:flex-row">
          <div className="relative w-full sm:w-80">
            <HiMagnifyingGlass className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[rgb(var(--rage-muted))]" />
            <Input value={query} onChange={event => setQuery(event.target.value)} className="pl-9" placeholder="Search session data" aria-label="Search V2 sessions" />
          </div>
          <div className="inline-flex h-9 rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-1" aria-label="Presence filter">
            {(["all", "online", "offline"] as const).map(option => <button key={option} type="button" onClick={() => setPresence(option)} className={`min-w-20 rounded px-3 text-sm font-medium capitalize ${presence === option ? "bg-primary-color text-white" : "text-[rgb(var(--rage-muted))] hover:bg-primary-color/10"}`}>{option}</button>)}
          </div>
        </div>
        <Button type="button" variant="secondary" onClick={() => void load()} disabled={loading}><HiArrowPath className="mr-2 h-4 w-4" />Refresh</Button>
      </div>
      {error && <div className="mb-4"><ErrorNotice message={error} /></div>}
      {notice && <div className="mb-4 rounded-md border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950 dark:text-emerald-200">{notice}</div>}
      <Section title="Gateway sessions">
        {loading && sessions.length === 0 ? <div className="flex min-h-56 items-center justify-center"><Spinner size="lg" /></div> : visible.length === 0 ? <EmptyState>{sessions.length === 0 ? "No V2 gateway sessions exist." : "No sessions match these filters."}</EmptyState> : <Table>
            <TableHeader><TableRow><TableHead>User</TableHead><TableHead>Presence</TableHead><TableHead>IP / loader</TableHead><TableHead>Hardware bindings</TableHead><TableHead>Device assurance</TableHead><TableHead>Lifetime</TableHead><TableHead>Action</TableHead></TableRow></TableHeader>
            <TableBody>{visible.map(session => <TableRow key={session.session_id}>
                <TableCell className="min-w-44 align-top">
                  <Link href={`/app/admin/v2/devices/${encodeURIComponent(session.user_id)}`} className="font-medium text-primary-color">{session.user_id}</Link>
                  <div className="mt-1 font-mono text-xs text-[rgb(var(--rage-muted))]" title={session.session_id}>{shortId(session.session_id, 16)}</div>
                </TableCell>
                <TableCell className="align-top">
                  <Status label={session.online ? "Online" : "Offline"} tone={session.online ? "good" : "neutral"} />
                  <div className="mt-1 whitespace-nowrap text-xs text-[rgb(var(--rage-muted))]">Last seen {formatDate(session.last_seen_at)}</div>
                </TableCell>
                <TableCell className="min-w-44 align-top">
                  <div className="font-mono text-xs">{session.ip_address}</div>
                  <div className="mt-1 text-xs text-[rgb(var(--rage-muted))]">Loader {session.loader_version}, protocol {session.protocol_version ?? "legacy"}</div>
                </TableCell>
                <TableCell className="min-w-56 align-top font-mono text-xs">
                  <div title={session.hardware_id_hash}>HW {shortId(session.hardware_id_hash, 18)}</div>
                  <div className="mt-1" title={session.gpu_hardware_id_hash}>GPU {shortId(session.gpu_hardware_id_hash, 18)}{session.legacy_gpu_fingerprint ? " (legacy)" : ""}</div>
                  <div className="mt-1" title={session.device_snapshot_digest ?? undefined}>Snapshot {shortId(session.device_snapshot_digest, 14)}</div>
                </TableCell>
                <TableCell className="min-w-44 align-top">
                  <Status label={session.device_attestation.assurance ?? "none"} tone={session.device_attestation.assurance === "tpm2" || session.device_attestation.assurance === "vbs" ? "good" : session.device_attestation.assurance === "unverified" ? "warning" : "neutral"} />
                  <div className="mt-1 font-mono text-xs text-[rgb(var(--rage-muted))]" title={session.device_key_id ?? undefined}>Key {shortId(session.device_key_id, 14)}</div>
                </TableCell>
                <TableCell className="min-w-44 align-top text-xs"><div>Created {formatDate(session.created_at)}</div><div className="mt-1 text-[rgb(var(--rage-muted))]">Expires {formatDate(session.expires_at)}</div></TableCell>
                <TableCell className="align-top"><ApprovalDialog title="Revoke V2 session" description="This immediately invalidates this gateway session and marks the underlying V2 core session offline." actionLabel="Revoke" variant="destructive" onApprove={credentials => revoke(session, credentials)} /></TableCell>
              </TableRow>)}</TableBody>
          </Table>}
      </Section>
    </PlainAdminPage>;
}
