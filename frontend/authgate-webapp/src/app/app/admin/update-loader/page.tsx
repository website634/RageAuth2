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
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    void loadStatus();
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
      <div className="grid max-w-5xl gap-4 lg:grid-cols-[minmax(0,1fr)_360px]">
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
              <dt>Updated</dt>
              <dd>{status.updated_at ? new Date(status.updated_at).toLocaleString() : "-"}</dd>
            </div>
          </dl>
        </aside>
      </div>
    </PlainAdminPage>;
}

async function readJsonResponse<T>(response: Response): Promise<T> {
  const text = await response.text();
  const data = text ? JSON.parse(text) : {};
  if (!response.ok) {
    throw new Error(data?.error || `${response.status} ${response.statusText}`);
  }
  return data as T;
}
