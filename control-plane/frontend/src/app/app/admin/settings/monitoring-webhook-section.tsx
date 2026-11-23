"use client";

import { FormEvent, useEffect, useState } from "react";
import {
  LuEye,
  LuEyeOff,
  LuRefreshCw,
  LuSave,
  LuSend,
  LuTrash2,
} from "react-icons/lu";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { adminApiFetch } from "@/lib/extra-api";

type MonitoringWebhookStatus = {
  configured: boolean;
  enabled: boolean;
  source: "dashboard" | "environment" | "none";
  masked_url: string | null;
  updated_at: string | null;
};

function apiErrorMessage(error: unknown, fallback: string) {
  if (!(error instanceof Error)) return fallback;
  try {
    const parsed = JSON.parse(error.message) as { detail?: string };
    return parsed.detail || fallback;
  } catch {
    return error.message || fallback;
  }
}

export function MonitoringWebhookSection() {
  const [status, setStatus] = useState<MonitoringWebhookStatus | null>(null);
  const [webhookUrl, setWebhookUrl] = useState("");
  const [showUrl, setShowUrl] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [removing, setRemoving] = useState(false);

  useEffect(() => {
    void loadStatus();
  }, []);

  async function loadStatus() {
    setLoading(true);
    try {
      const nextStatus = await adminApiFetch<MonitoringWebhookStatus>(
        "/monitoring/webhook",
        { cache: "no-store" },
      );
      setStatus(nextStatus);
    } catch (error) {
      toast.error(apiErrorMessage(error, "Failed to load monitoring webhook"));
    } finally {
      setLoading(false);
    }
  }

  async function saveWebhook(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const normalizedUrl = webhookUrl.trim();
    if (!normalizedUrl) return;
    setSaving(true);
    try {
      const nextStatus = await adminApiFetch<MonitoringWebhookStatus>(
        "/monitoring/webhook",
        {
          method: "PUT",
          body: JSON.stringify({ webhook_url: normalizedUrl }),
        },
      );
      setStatus(nextStatus);
      setWebhookUrl("");
      setShowUrl(false);
      toast.success("Monitoring webhook saved securely");
    } catch (error) {
      toast.error(apiErrorMessage(error, "Failed to save monitoring webhook"));
    } finally {
      setSaving(false);
    }
  }

  async function testWebhook() {
    setTesting(true);
    try {
      await adminApiFetch<{ delivered: boolean; message: string }>(
        "/monitoring/webhook/test",
        { method: "POST" },
      );
      toast.success("Test event delivered to Discord");
    } catch (error) {
      toast.error(apiErrorMessage(error, "Webhook test failed"));
    } finally {
      setTesting(false);
    }
  }

  async function removeWebhook() {
    if (!window.confirm("Disable and remove the monitoring webhook?")) return;
    setRemoving(true);
    try {
      const nextStatus = await adminApiFetch<MonitoringWebhookStatus>(
        "/monitoring/webhook",
        { method: "DELETE" },
      );
      setStatus(nextStatus);
      setWebhookUrl("");
      toast.success("Monitoring webhook removed");
    } catch (error) {
      toast.error(
        apiErrorMessage(error, "Failed to remove monitoring webhook"),
      );
    } finally {
      setRemoving(false);
    }
  }

  const busy = loading || saving || testing || removing;
  const configured = Boolean(status?.configured && status.enabled);
  const sourceLabel =
    status?.source === "dashboard"
      ? "Encrypted dashboard setting"
      : status?.source === "environment"
        ? "Environment fallback"
        : "Not configured";

  return (
    <section className="border-t border-[rgb(var(--rage-border))] pt-8">
      <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold">Monitoring webhook</h2>
          <p className="mt-1 text-sm text-[rgb(var(--rage-muted))]">
            Discord security and audit delivery
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span
            className={
              "rounded-md px-2 py-1 text-xs font-semibold " +
              (configured
                ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                : "bg-zinc-500/10 text-[rgb(var(--rage-muted))]")
            }
          >
            {loading ? "Loading" : configured ? "Connected" : "Disabled"}
          </span>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="h-8 w-8"
            onClick={() => void loadStatus()}
            disabled={busy}
            aria-label="Refresh webhook status"
            title="Refresh webhook status"
          >
            <LuRefreshCw className={loading ? "animate-spin" : ""} />
          </Button>
        </div>
      </div>

      <div className="mb-5 grid gap-3 text-sm sm:grid-cols-2">
        <div>
          <p className="text-xs font-medium uppercase text-[rgb(var(--rage-muted))]">
            Storage
          </p>
          <p className="mt-1 font-medium">{sourceLabel}</p>
        </div>
        <div>
          <p className="text-xs font-medium uppercase text-[rgb(var(--rage-muted))]">
            Destination
          </p>
          <p className="mt-1 break-all font-mono text-xs">
            {status?.masked_url || "No destination"}
          </p>
        </div>
      </div>

      <form onSubmit={saveWebhook} className="space-y-3">
        <div className="space-y-2">
          <Label htmlFor="monitoring-webhook-url">Discord webhook URL</Label>
          <div className="relative max-w-2xl">
            <Input
              id="monitoring-webhook-url"
              type={showUrl ? "text" : "password"}
              value={webhookUrl}
              onChange={(event) => setWebhookUrl(event.target.value)}
              placeholder="https://discord.com/api/webhooks/..."
              autoComplete="off"
              spellCheck={false}
              className="pr-11 font-mono text-xs"
              disabled={busy}
            />
            <button
              type="button"
              className="absolute right-1 top-1 inline-flex h-7 w-8 items-center justify-center rounded-md text-[rgb(var(--rage-muted))] hover:bg-primary-color/10 hover:text-[rgb(var(--rage-foreground))] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-color/40"
              onClick={() => setShowUrl((value) => !value)}
              aria-label={showUrl ? "Hide webhook URL" : "Show webhook URL"}
              title={showUrl ? "Hide webhook URL" : "Show webhook URL"}
            >
              {showUrl ? <LuEyeOff /> : <LuEye />}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <Button
            type="submit"
            variant="primary"
            disabled={busy || !webhookUrl.trim()}
          >
            <LuSave className="mr-2" />
            {saving ? "Saving" : configured ? "Replace" : "Save"}
          </Button>
          <Button
            type="button"
            variant="outline"
            onClick={() => void testWebhook()}
            disabled={busy || !configured}
          >
            <LuSend className="mr-2" />
            {testing ? "Sending" : "Send test"}
          </Button>
          <Button
            type="button"
            variant="destructive-outline"
            onClick={() => void removeWebhook()}
            disabled={busy || !configured}
          >
            <LuTrash2 className="mr-2" />
            {removing ? "Removing" : "Remove"}
          </Button>
        </div>
      </form>
    </section>
  );
}
