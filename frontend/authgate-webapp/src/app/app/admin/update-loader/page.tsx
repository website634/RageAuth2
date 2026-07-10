"use client";

import { useEffect, useState } from "react";
import { toast } from "sonner";
import { PlainAdminPage } from "../components/plain-admin-page";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";

type LoaderStatusValue = "online" | "update";

type LoaderStatus = {
  success: boolean;
  status: LoaderStatusValue;
  title: string;
  message: string;
  revision: string;
  updated_at: string;
  manifest_signature?: string;
};

type SecurityEvent = {
  id: string;
  type: string;
  severity: "info" | "warning" | "critical";
  code: string;
  message: string;
  ipAddress: string;
  method: string;
  path: string;
  userAgent?: string;
  hardwareHash?: string;
  gpuHardwareHash?: string;
  loaderVersion?: string;
  sessionHash?: string;
  created_at: string;
};

type SecuritySummary = {
  window_minutes: number;
  total: number;
  critical: number;
  warning: number;
  by_code: Record<string, number>;
};

type SecurityEventsResponse = {
  success: boolean;
  summary: SecuritySummary;
  events: SecurityEvent[];
};

const defaultStatus: LoaderStatus = {
  success: true,
  status: "online",
  title: "Loader online",
  message: "The loader is accepting sign-ins.",
  revision: "",
  updated_at: ""
};

export default function Page() {
  const [status, setStatus] = useState<LoaderStatus>(defaultStatus);
  const [security, setSecurity] = useState<SecurityEventsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [securityLoading, setSecurityLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    void loadStatus();
    void loadSecurity();
  }, []);

  async function loadStatus() {
    setLoading(true);
    try {
      const response = await fetch("/api/loader-status", { cache: "no-store" });
      const data = await readJsonResponse<LoaderStatus>(response);
      setStatus(data);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Failed to load loader status");
    } finally {
      setLoading(false);
    }
  }

  async function loadSecurity() {
    setSecurityLoading(true);
    try {
      const response = await fetch("/api/loader-security?limit=25&minutes=60", { cache: "no-store" });
      const data = await readJsonResponse<SecurityEventsResponse>(response);
      setSecurity(data);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Failed to load loader security alerts");
    } finally {
      setSecurityLoading(false);
    }
  }

  async function saveStatus(nextStatus?: LoaderStatusValue) {
    setSaving(true);
    try {
      const payload = {
        status: nextStatus ?? status.status,
        title: status.title,
        message: status.message
      };
      const response = await fetch("/api/loader-status", {
        method: "PUT",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify(payload)
      });
      const data = await readJsonResponse<LoaderStatus>(response);
      setStatus(data);
      toast.success(data.status === "online" ? "Loader is online" : "Loader update mode enabled");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "Failed to save loader status");
    } finally {
      setSaving(false);
    }
  }

  return <PlainAdminPage title="Update & Loader">
      <div className="grid max-w-6xl gap-4 lg:grid-cols-[minmax(0,1fr)_360px]">
        <section className="rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4 shadow-sm">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">Loader status</h2>
              <p className="mt-1 text-sm text-[rgb(var(--rage-muted))]">
                Update mode blocks login and protected SDK calls until this is set back online.
              </p>
            </div>
            <span className={"rounded-md px-2 py-1 text-xs font-semibold " + (status.status === "online" ? "bg-emerald-500/10 text-emerald-500" : "bg-amber-500/10 text-amber-500")}>
              {loading ? "Loading" : status.status === "online" ? "Online" : "Update"}
            </span>
          </div>

          <div className="grid gap-4">
            <div className="grid gap-2">
              <Label htmlFor="loader-status">Status</Label>
              <Select value={status.status} onValueChange={value => setStatus(prev => ({ ...prev, status: value as LoaderStatusValue }))}>
                <SelectTrigger id="loader-status">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="online">Online</SelectItem>
                  <SelectItem value="update">Update</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="grid gap-2">
              <Label htmlFor="loader-title">Message box title</Label>
              <Input id="loader-title" maxLength={120} value={status.title} onChange={event => setStatus(prev => ({ ...prev, title: event.target.value }))} />
            </div>

            <div className="grid gap-2">
              <Label htmlFor="loader-message">Message box message</Label>
              <Textarea id="loader-message" maxLength={2000} rows={6} value={status.message} onChange={event => setStatus(prev => ({ ...prev, message: event.target.value }))} />
            </div>

            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="primary" disabled={saving || loading} onClick={() => saveStatus()}>
                Save status
              </Button>
              <Button type="button" variant="secondary" disabled={saving || loading} onClick={() => saveStatus("online")}>
                Set online
              </Button>
              <Button type="button" variant="destructive" disabled={saving || loading} onClick={() => saveStatus("update")}>
                Enable update mode
              </Button>
            </div>
          </div>
        </section>

        <aside className="rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4 shadow-sm">
          <h2 className="text-sm font-semibold">Loader preview</h2>
          <div className="mt-4 rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-bg))] p-4 shadow-sm">
            <div className="text-sm font-semibold">{status.title || "Loader update required"}</div>
            <p className="mt-2 whitespace-pre-wrap text-sm text-[rgb(var(--rage-muted))]">
              {status.message || "The loader is currently being updated. Please try again later."}
            </p>
            <div className="mt-4 flex justify-end">
              <Button type="button" size="default" variant={status.status === "online" ? "secondary" : "primary"}>
                Close
              </Button>
            </div>
          </div>
          <dl className="mt-4 space-y-2 text-xs text-[rgb(var(--rage-muted))]">
            <div className="flex justify-between gap-3">
              <dt>Revision</dt>
              <dd className="max-w-[190px] truncate font-mono">{status.revision || "-"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt>Manifest signature</dt>
              <dd className="max-w-[190px] truncate font-mono">{status.manifest_signature || "-"}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt>Updated</dt>
              <dd>{status.updated_at ? new Date(status.updated_at).toLocaleString() : "-"}</dd>
            </div>
          </dl>
        </aside>
      </div>
      <section className="mt-4 max-w-6xl rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4 shadow-sm">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold">Security alerts</h2>
            <p className="mt-1 text-sm text-[rgb(var(--rage-muted))]">
              Recent gateway abuse signals from replay attempts, signature failures, device mismatches, and rate limits.
            </p>
          </div>
          <Button type="button" variant="secondary" disabled={securityLoading} onClick={() => loadSecurity()}>
            Refresh alerts
          </Button>
        </div>

        <div className="grid gap-3 sm:grid-cols-3">
          <Metric label="Events / 60m" value={securityLoading ? "..." : String(security?.summary.total ?? 0)} tone="neutral" />
          <Metric label="Critical" value={securityLoading ? "..." : String(security?.summary.critical ?? 0)} tone="critical" />
          <Metric label="Warnings" value={securityLoading ? "..." : String(security?.summary.warning ?? 0)} tone="warning" />
        </div>

        <div className="mt-4 overflow-x-auto rounded-md border border-[rgb(var(--rage-border))]">
          <table className="w-full min-w-[760px] text-left text-sm">
            <thead className="bg-[rgb(var(--rage-bg))] text-xs uppercase text-[rgb(var(--rage-muted))]">
              <tr>
                <th className="px-3 py-2 font-semibold">Time</th>
                <th className="px-3 py-2 font-semibold">Severity</th>
                <th className="px-3 py-2 font-semibold">Code</th>
                <th className="px-3 py-2 font-semibold">Source</th>
                <th className="px-3 py-2 font-semibold">Path</th>
                <th className="px-3 py-2 font-semibold">Device</th>
              </tr>
            </thead>
            <tbody>
              {(security?.events ?? []).map(event => <tr key={event.id} className="border-t border-[rgb(var(--rage-border))]">
                  <td className="whitespace-nowrap px-3 py-2 text-xs text-[rgb(var(--rage-muted))]">
                    {new Date(event.created_at).toLocaleString()}
                  </td>
                  <td className="px-3 py-2">
                    <span className={"rounded-md px-2 py-1 text-xs font-semibold " + severityClass(event.severity)}>
                      {event.severity}
                    </span>
                  </td>
                  <td className="px-3 py-2 font-mono text-xs">{event.code}</td>
                  <td className="px-3 py-2 font-mono text-xs">{event.ipAddress}</td>
                  <td className="px-3 py-2 font-mono text-xs">{event.method} {event.path}</td>
                  <td className="px-3 py-2 font-mono text-xs">
                    {event.hardwareHash ? event.hardwareHash.slice(0, 12) : "-"}
                    {event.gpuHardwareHash ? ` / ${event.gpuHardwareHash.slice(0, 12)}` : ""}
                  </td>
                </tr>)}
              {!securityLoading && (security?.events.length ?? 0) === 0 && <tr>
                  <td colSpan={6} className="px-3 py-8 text-center text-sm text-[rgb(var(--rage-muted))]">
                    No security alerts in the current window.
                  </td>
                </tr>}
              {securityLoading && <tr>
                  <td colSpan={6} className="px-3 py-8 text-center text-sm text-[rgb(var(--rage-muted))]">
                    Loading security alerts...
                  </td>
                </tr>}
            </tbody>
          </table>
        </div>
      </section>
    </PlainAdminPage>;
}

function Metric({ label, value, tone }: { label: string; value: string; tone: "neutral" | "warning" | "critical" }) {
  return <div className="rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-bg))] p-3">
      <div className="text-xs font-medium text-[rgb(var(--rage-muted))]">{label}</div>
      <div className={"mt-1 text-2xl font-semibold " + (tone === "critical" ? "text-red-500" : tone === "warning" ? "text-amber-500" : "")}>
        {value}
      </div>
    </div>;
}

function severityClass(severity: SecurityEvent["severity"]) {
  if (severity === "critical") {
    return "bg-red-500/10 text-red-500";
  }
  if (severity === "warning") {
    return "bg-amber-500/10 text-amber-500";
  }
  return "bg-emerald-500/10 text-emerald-500";
}

async function readJsonResponse<T>(response: Response): Promise<T> {
  const text = await response.text();
  const data = text ? JSON.parse(text) : {};
  if (!response.ok) {
    throw new Error(data?.error || `${response.status} ${response.statusText}`);
  }
  return data as T;
}
