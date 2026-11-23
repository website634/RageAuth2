"use client";

import { useCallback, useEffect, useState } from "react";
import { HiArrowPath } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { PlainAdminPage } from "../../components/plain-admin-page";
import { ApprovalDialog } from "../approval-dialog";
import { errorMessage, v2ApiFetch } from "../api";
import { EmptyState, ErrorNotice, Section, Status, formatDate, shortId } from "../components";
import type { ApprovalCredentials, MaintenanceCommand, MaintenanceCommandResponse, MaintenanceResponse } from "../types";

const USER_ID = /^[0-9A-Za-z._:-]{1,128}$/;

export default function Page() {
  const application = useApplication();
  const [commands, setCommands] = useState<MaintenanceCommand[]>([]);
  const [userId, setUserId] = useState("");
  const [title, setTitle] = useState("Maintenance restart requested");
  const [message, setMessage] = useState("A maintenance restart is required. Save your work before accepting.");
  const [countdown, setCountdown] = useState(60);
  const [expiresIn, setExpiresIn] = useState(300);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await v2ApiFetch<MaintenanceResponse>(application.id, "/maintenance-restarts?limit=500");
      setCommands(response.commands);
    } catch (reason) {
      setError(errorMessage(reason, "Failed to load maintenance commands"));
    } finally {
      setLoading(false);
    }
  }, [application.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const formValid = USER_ID.test(userId) && title.trim().length >= 1 && title.trim().length <= 120 && message.trim().length >= 1 && message.trim().length <= 2000 && countdown >= 30 && countdown <= 300 && expiresIn >= 60 && expiresIn <= 600;

  async function create(credentials: ApprovalCredentials) {
    try {
      const response = await v2ApiFetch<MaintenanceCommandResponse>(application.id, "/maintenance-restarts", {
        method: "POST",
        body: JSON.stringify({
          ...credentials,
          user_id: userId,
          title: title.trim(),
          message: message.trim(),
          countdown_seconds: countdown,
          expires_in_seconds: expiresIn
        })
      });
      setNotice(`Command ${shortId(response.command.command_id)} was created for ${response.command.user_id}.`);
      await load();
    } catch (reason) {
      throw new Error(errorMessage(reason, "Failed to create the maintenance command"));
    }
  }

  async function cancel(command: MaintenanceCommand, credentials: ApprovalCredentials) {
    try {
      await v2ApiFetch<MaintenanceCommandResponse>(application.id, `/maintenance-restarts/${command.command_id}/cancel`, {
        method: "POST",
        body: JSON.stringify(credentials)
      });
      setNotice(`Command ${shortId(command.command_id)} was cancelled.`);
      await load();
    } catch (reason) {
      throw new Error(errorMessage(reason, "Failed to cancel the maintenance command"));
    }
  }

  return <PlainAdminPage title="V2 Maintenance">
      {error && <div className="mb-4"><ErrorNotice message={error} /></div>}
      {notice && <div className="mb-4 rounded-md border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950 dark:text-emerald-200">{notice}</div>}
      <div className="grid gap-5 xl:grid-cols-[minmax(22rem,0.8fr)_minmax(0,1.7fr)]">
        <Section title="New user-confirmed restart">
          <div className="grid gap-4 p-4">
            <p className="text-sm text-[rgb(var(--rage-muted))]">The loader shows the title, message, and countdown. The user must explicitly accept before Windows can restart.</p>
            <div className="grid gap-2"><Label htmlFor="maintenance-user">V2 user ID</Label><Input id="maintenance-user" value={userId} onChange={event => setUserId(event.target.value)} maxLength={128} placeholder="User ID" /></div>
            <div className="grid gap-2"><Label htmlFor="maintenance-title">Dialog title</Label><Input id="maintenance-title" value={title} onChange={event => setTitle(event.target.value)} maxLength={120} /></div>
            <div className="grid gap-2"><Label htmlFor="maintenance-message">Message</Label><Textarea id="maintenance-message" className="min-h-28" value={message} onChange={event => setMessage(event.target.value)} maxLength={2000} /></div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="grid gap-2"><Label htmlFor="maintenance-countdown">Countdown, seconds</Label><Input id="maintenance-countdown" type="number" min={30} max={300} value={countdown} onChange={event => setCountdown(Number(event.target.value))} /></div>
              <div className="grid gap-2"><Label htmlFor="maintenance-expiry">Offer expires, seconds</Label><Input id="maintenance-expiry" type="number" min={60} max={600} value={expiresIn} onChange={event => setExpiresIn(Number(event.target.value))} /></div>
            </div>
            <ApprovalDialog title="Authorize maintenance command" description="The primary global administrator may re-authenticate; scoped administrators require a separate approver." actionLabel="Create command" disabled={!formValid} onApprove={create} />
          </div>
        </Section>

        <Section title="Command history" action={<Button type="button" variant="secondary" onClick={() => void load()} disabled={loading}><HiArrowPath className="mr-2 h-4 w-4" />Refresh</Button>}>
          {loading && commands.length === 0 ? <div className="flex min-h-56 items-center justify-center"><Spinner size="lg" /></div> : commands.length === 0 ? <EmptyState>No V2 maintenance commands have been issued.</EmptyState> : <Table>
              <TableHeader><TableRow><TableHead>User / command</TableHead><TableHead>Message</TableHead><TableHead>State</TableHead><TableHead>Timing</TableHead><TableHead>Action</TableHead></TableRow></TableHeader>
              <TableBody>{commands.map(command => <TableRow key={command.command_id}>
                  <TableCell className="min-w-48 align-top"><div className="font-medium">{command.user_id}</div><div className="mt-1 font-mono text-xs text-[rgb(var(--rage-muted))]" title={command.command_id}>{shortId(command.command_id, 16)}</div></TableCell>
                  <TableCell className="min-w-72 align-top"><div className="font-medium">{command.title}</div><div className="mt-1 whitespace-pre-wrap text-sm text-[rgb(var(--rage-muted))]">{command.message}</div></TableCell>
                  <TableCell className="align-top"><Status label={command.state} tone={command.state === "failed" ? "critical" : command.state === "pending" || command.state === "delivered" ? "warning" : command.state === "scheduled" ? "good" : "neutral"} /></TableCell>
                  <TableCell className="min-w-52 align-top text-xs"><div>Created {formatDate(command.created_at)}</div><div className="mt-1">Expires {formatDate(command.expires_at)}</div><div className="mt-1 text-[rgb(var(--rage-muted))]">Countdown {command.countdown_seconds}s</div>{command.delivered_at && <div className="mt-1">Delivered {formatDate(command.delivered_at)}</div>}{command.decided_at && <div className="mt-1">Decided {formatDate(command.decided_at)}</div>}{command.result_at && <div className="mt-1">Result {formatDate(command.result_at)}</div>}</TableCell>
                  <TableCell className="align-top">{command.state === "pending" || command.state === "delivered" ? <ApprovalDialog title="Cancel maintenance command" description="This prevents further delivery or acceptance of this V2 command." actionLabel="Cancel" variant="destructive" onApprove={credentials => cancel(command, credentials)} /> : <span className="text-xs text-[rgb(var(--rage-muted))]">Closed</span>}</TableCell>
                </TableRow>)}</TableBody>
            </Table>}
        </Section>
      </div>
    </PlainAdminPage>;
}
