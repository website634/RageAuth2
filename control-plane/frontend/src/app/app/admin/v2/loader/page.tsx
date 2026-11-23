"use client";

import { useCallback, useEffect, useState } from "react";
import { HiArrowPath, HiCheckCircle, HiExclamationTriangle } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { PlainAdminPage } from "../../components/plain-admin-page";
import { ApprovalDialog } from "../approval-dialog";
import { errorMessage, v2ApiFetch } from "../api";
import { ErrorNotice, Metric, Section, formatDate } from "../components";
import type { ApprovalCredentials, LoaderStatus } from "../types";

export default function Page() {
  const application = useApplication();
  const [current, setCurrent] = useState<LoaderStatus | null>(null);
  const [status, setStatus] = useState<LoaderStatus["status"]>("online");
  const [title, setTitle] = useState("");
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await v2ApiFetch<LoaderStatus>(application.id, "/loader-status");
      setCurrent(response);
      setStatus(response.status);
      setTitle(response.title ?? "");
      setMessage(response.message ?? "");
    } catch (reason) {
      setError(errorMessage(reason, "Failed to load the signed V2 loader status"));
    } finally {
      setLoading(false);
    }
  }, [application.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const valid = status === "online" ? title.trim().length <= 120 && message.trim().length <= 2000 : title.trim().length >= 1 && title.trim().length <= 120 && message.trim().length >= 1 && message.trim().length <= 2000;
  const changed = Boolean(current) && (status !== current?.status || title.trim() !== (current?.title ?? "") || message.trim() !== (current?.message ?? ""));

  async function update(credentials: ApprovalCredentials) {
    try {
      const payload: Record<string, unknown> = { ...credentials, status };
      if (title.trim()) {
        payload.title = title.trim();
      }
      payload.message = message.trim();
      const response = await v2ApiFetch<LoaderStatus>(application.id, "/loader-status", {
        method: "PUT",
        body: JSON.stringify(payload)
      });
      setCurrent(response);
      setStatus(response.status);
      setTitle(response.title ?? "");
      setMessage(response.message ?? "");
      setNotice(`Signed V2 loader status revision ${response.revision} is active.`);
    } catch (reason) {
      throw new Error(errorMessage(reason, "Failed to update the signed loader status"));
    }
  }

  return <PlainAdminPage title="V2 Loader Control">
      {error && <div className="mb-4"><ErrorNotice message={error} /></div>}
      {notice && <div className="mb-4 rounded-md border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950 dark:text-emerald-200">{notice}</div>}
      {loading && !current ? <div className="flex min-h-64 items-center justify-center"><Spinner size="lg" /></div> : <div className="space-y-5">
          <div className="grid gap-3 sm:grid-cols-3">
            <Metric label="Published status" value={current?.status ?? "Unavailable"} tone={current?.status === "online" ? "good" : current?.status === "update" ? "warning" : "neutral"} />
            <Metric label="Signed revision" value={current?.revision ?? 0} />
            <Metric label="Last changed" value={formatDate(current?.updated_at)} />
          </div>
          <div className="grid gap-5 xl:grid-cols-2">
            <Section title="Status configuration" action={<Button type="button" variant="secondary" onClick={() => void load()} disabled={loading}><HiArrowPath className="mr-2 h-4 w-4" />Reload</Button>}>
              <div className="grid gap-4 p-4">
                <div className="grid gap-2">
                  <Label>Loader mode</Label>
                  <div className="grid grid-cols-2 rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-1" role="radiogroup" aria-label="V2 loader mode">
                    <button type="button" role="radio" aria-checked={status === "online"} onClick={() => setStatus("online")} className={`flex h-9 items-center justify-center rounded text-sm font-medium ${status === "online" ? "bg-emerald-600 text-white" : "text-[rgb(var(--rage-muted))] hover:bg-emerald-500/10"}`}><HiCheckCircle className="mr-2 h-4 w-4" />Online</button>
                    <button type="button" role="radio" aria-checked={status === "update"} onClick={() => setStatus("update")} className={`flex h-9 items-center justify-center rounded text-sm font-medium ${status === "update" ? "bg-amber-600 text-white" : "text-[rgb(var(--rage-muted))] hover:bg-amber-500/10"}`}><HiExclamationTriangle className="mr-2 h-4 w-4" />Update mode</button>
                  </div>
                </div>
                <div className="grid gap-2"><Label htmlFor="loader-title">Message title</Label><Input id="loader-title" value={title} onChange={event => setTitle(event.target.value)} maxLength={120} placeholder={status === "update" ? "Service update" : "Optional online title"} /></div>
                <div className="grid gap-2"><Label htmlFor="loader-message">Message</Label><Textarea id="loader-message" className="min-h-32" value={message} onChange={event => setMessage(event.target.value)} maxLength={2000} placeholder="Message shown by the V2 loader" /></div>
                <ApprovalDialog title="Publish signed loader status" description="The gateway signs this status. The primary global administrator may re-authenticate; scoped administrators require a separate approver." actionLabel="Publish status" disabled={!valid || !changed} onApprove={update} />
              </div>
            </Section>

            <Section title="Loader dialog preview">
              <div className="flex min-h-96 items-center justify-center bg-[rgb(var(--rage-elevated))] p-5">
                <div className="w-full max-w-md overflow-hidden rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] shadow-xl">
                  <div className={`h-1 ${status === "online" ? "bg-emerald-500" : "bg-amber-500"}`} />
                  <div className="p-5">
                    <div className="flex items-start gap-3">
                      {status === "online" ? <HiCheckCircle className="mt-0.5 h-6 w-6 shrink-0 text-emerald-500" /> : <HiExclamationTriangle className="mt-0.5 h-6 w-6 shrink-0 text-amber-500" />}
                      <div className="min-w-0"><h3 className="break-words text-base font-semibold">{title.trim() || (status === "online" ? "RageAuth V2 is online" : "Update in progress")}</h3><p className="mt-2 whitespace-pre-wrap break-words text-sm text-[rgb(var(--rage-muted))]">{message.trim() || (status === "online" ? "The loader can continue normally." : "The loader will close until the service is available.")}</p></div>
                    </div>
                    <div className="mt-5 flex justify-end"><span className={`inline-flex h-8 items-center rounded-md px-4 text-sm font-medium text-white ${status === "online" ? "bg-emerald-600" : "bg-primary-color"}`}>{status === "online" ? "Continue" : "Close"}</span></div>
                  </div>
                </div>
              </div>
            </Section>
          </div>
        </div>}
    </PlainAdminPage>;
}
