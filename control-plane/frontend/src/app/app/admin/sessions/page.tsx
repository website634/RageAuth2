"use client";

import { useCallback, useEffect, useState } from "react";
import { HiArrowPath } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { adminApiFetch } from "@/lib/extra-api";
import { Card, CardSection } from "../components/card";
import { PlainAdminPage } from "../components/plain-admin-page";

type ActiveSession = {
  session_id: string;
  username: string | null;
  credential_type: string | null;
  issued_at: string;
  expires_at: string;
  ip_address: string | null;
  user_agent: string | null;
  auth_method: string;
  hardware_id: string | null;
  gpu_hardware_id: string | null;
  online: boolean;
  presence_status: "online" | "offline";
  last_seen_at: string;
  offline_since: string | null;
  presence_timeout_seconds: number;
};

function dateText(value: string | null) {
  if (!value) {
    return "Never";
  }
  return new Date(value).toLocaleString();
}

function Presence({ session }: { session: ActiveSession }) {
  return <div className="min-w-32">
      <div className="flex items-center gap-2 font-medium">
        <span className={`h-2 w-2 rounded-full ${session.online ? "bg-emerald-500" : "bg-neutral-400 dark:bg-neutral-600"}`} />
        {session.online ? "Online" : "Offline"}
      </div>
      <div className="mt-1 text-xs text-neutral-500 dark:text-neutral-400">
        {session.online ? `Seen ${dateText(session.last_seen_at)}` : `Since ${dateText(session.offline_since)}`}
      </div>
    </div>;
}

export default function Page() {
  const application = useApplication();
  const [sessions, setSessions] = useState<ActiveSession[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadSessions = useCallback(async (showLoading = true) => {
    if (showLoading) {
      setLoading(true);
    }
    setError(null);
    try {
      const data = await adminApiFetch<ActiveSession[]>(`/applications/${application.id}/sessions`);
      setSessions(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load sessions");
    } finally {
      if (showLoading) {
        setLoading(false);
      }
    }
  }, [application.id]);

  useEffect(() => {
    void loadSessions();
    const refreshTimer = window.setInterval(() => {
      void loadSessions(false);
    }, 15000);
    return () => window.clearInterval(refreshTimer);
  }, [loadSessions]);

  async function revoke(session: ActiveSession) {
    setError(null);
    await adminApiFetch<void>(`/applications/${application.id}/sessions/${encodeURIComponent(session.session_id)}`, {
      method: "DELETE"
    });
    await loadSessions();
  }

  return <PlainAdminPage title="Sessions">
      <div className="mb-4 flex justify-end">
        <Button type="button" variant="secondary" onClick={() => void loadSessions()} disabled={loading}>
          <HiArrowPath className="mr-2 h-4 w-4" />
          Refresh
        </Button>
      </div>
      {error && <div className="mb-4 rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950 dark:text-rose-200">{error}</div>}
      <Card>
        <CardSection>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>User</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Auth</TableHead>
                <TableHead>IP</TableHead>
                <TableHead>HWID</TableHead>
                <TableHead>GPU HWID</TableHead>
                <TableHead>Last heartbeat</TableHead>
                <TableHead>Issued</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead className="w-28">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {sessions.map(session => <TableRow key={session.session_id}>
                  <TableCell>
                    <div className="font-medium">{session.username || "Unknown"}</div>
                    <div className="text-xs text-neutral-500 dark:text-neutral-400">{session.credential_type || "Unknown"}</div>
                  </TableCell>
                  <TableCell><Presence session={session} /></TableCell>
                  <TableCell>{session.auth_method}</TableCell>
                  <TableCell className="font-mono text-xs">{session.ip_address || "None"}</TableCell>
                  <TableCell className="max-w-[14rem] break-all font-mono text-xs">{session.hardware_id || "None"}</TableCell>
                  <TableCell className="max-w-[14rem] break-all font-mono text-xs">{session.gpu_hardware_id || "None"}</TableCell>
                  <TableCell>{dateText(session.last_seen_at)}</TableCell>
                  <TableCell>{dateText(session.issued_at)}</TableCell>
                  <TableCell>{dateText(session.expires_at)}</TableCell>
                  <TableCell>
                    <Button type="button" variant="secondary" onClick={() => revoke(session)}>
                      Revoke
                    </Button>
                  </TableCell>
                </TableRow>)}
              {sessions.length === 0 && <TableRow>
                  <TableCell colSpan={10} className="text-center text-neutral-500">No sessions</TableCell>
                </TableRow>}
            </TableBody>
          </Table>
        </CardSection>
      </Card>
    </PlainAdminPage>;
}
