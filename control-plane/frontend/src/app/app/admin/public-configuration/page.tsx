"use client";

import { useEffect, useState } from "react";
import { HiArrowPath, HiClipboardDocument } from "react-icons/hi2";
import { toast } from "sonner";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
import { adminApiFetch } from "@/lib/extra-api";
import { PlainAdminPage } from "../components/plain-admin-page";

type Configuration = {
  application_id: string; gateway_url: string; loader_version: string;
  signing_key_id: string; server_public_key: string;
  secondary_signing_key_id: string; secondary_server_public_key: string;
  tls_spki_pins: string[]; tls_ca_cert_file: string;
  allowed_loader_versions: string[]; checked_at: string;
  loader_status: { status: string; title?: string; message?: string };
};

export default function PublicConfigurationPage() {
  const application = useApplication();
  const [data, setData] = useState<Configuration | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    let pending = false;
    setData(null);
    const refresh = async () => {
      if (pending) return;
      pending = true;
      setBusy(true);
      try {
        const result = await adminApiFetch<Configuration>(`/applications/${application.id}/v2/public-configuration`, { cache: "no-store", signal: controller.signal });
        if (!controller.signal.aborted) {
          if (result.application_id !== application.id) throw new Error("Application configuration did not match");
          setData(result); setError("");
        }
      } catch (failure) {
        if (!controller.signal.aborted) { setData(null); setError(failure instanceof Error ? failure.message : "Configuration is unavailable"); }
      } finally {
        pending = false;
        if (!controller.signal.aborted) setBusy(false);
      }
    };
    void refresh();
    const timer = setInterval(refresh, 30000);
    return () => { controller.abort(); clearInterval(timer); };
  }, [application.id, revision]);
  async function copy(value: string) {
    try { await navigator.clipboard.writeText(value); toast.success("Copied"); }
    catch { toast.error("Clipboard unavailable"); }
  }
  const rows: [string, string][] = data ? [
    ["Application", application.name], ["Application ID", data.application_id], ["Gateway URL", data.gateway_url],
    ["Loader version", data.loader_version], ["Accepted versions", data.allowed_loader_versions.join(", ")],
    ["Signing Key ID", data.signing_key_id], ["Server public key", data.server_public_key],
    ["Secondary Signing Key ID", data.secondary_signing_key_id], ["Secondary server public key", data.secondary_server_public_key],
    ["TLS public-key pins", data.tls_spki_pins.join(";")], ["TLS CA certificate file", data.tls_ca_cert_file]
  ] : [];
  const environment = data ? [
    `RAGEAUTH_V2_GATEWAY_URL=${data.gateway_url}`,
    `RAGEAUTH_V2_APPLICATION_ID=${data.application_id}`,
    `RAGEAUTH_V2_LOADER_VERSION=${data.loader_version}`,
    `RAGEAUTH_V2_SIGNING_KEY_ID=${data.signing_key_id}`,
    `RAGEAUTH_V2_SERVER_PUBLIC_KEY=${data.server_public_key}`,
    `RAGEAUTH_V2_SECONDARY_SIGNING_KEY_ID=${data.secondary_signing_key_id}`,
    `RAGEAUTH_V2_SECONDARY_SERVER_PUBLIC_KEY=${data.secondary_server_public_key}`,
    `RAGEAUTH_V2_TLS_SPKI_PIN=${data.tls_spki_pins.join(";")}`,
    `RAGEAUTH_V2_TLS_CA_CERT_FILE=${data.tls_ca_cert_file}`,
  ].join("\n") : "";
  return <PlainAdminPage title="Public Configuration">
    <section className="max-w-5xl space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 text-sm">
          {data && <><span className={data.loader_status.status === "online" ? "font-medium text-emerald-700 dark:text-emerald-400" : "font-medium text-amber-700 dark:text-amber-400"}>{data.loader_status.status === "online" ? "Loader online" : "Loader update"}</span>
          <span className="ml-3 text-neutral-500 dark:text-neutral-400">Checked {new Date(data.checked_at).toLocaleString()}</span></>}
          {!data && !error && "Loading configuration..."}
        </div>
        <Button type="button" variant="outline" size="icon" title="Refresh configuration" aria-label="Refresh configuration" disabled={busy} onClick={() => setRevision(value => value + 1)}><HiArrowPath className={`h-4 w-4 ${busy ? "animate-spin" : ""}`} /></Button>
      </div>
      {error && <p role="alert" className="break-words text-sm text-red-600 dark:text-red-400">{error}</p>}
      {data?.loader_status.status === "update" && <div className="border-l-2 border-amber-500 pl-3"><h2 className="text-base font-medium">{data.loader_status.title}</h2><p className="whitespace-pre-wrap break-words text-sm">{data.loader_status.message}</p></div>}
      {data && <section aria-labelledby="sdk-environment-title" className="overflow-hidden rounded-md border border-neutral-200 dark:border-neutral-800">
        <div className="flex items-center justify-between gap-3 border-b border-neutral-200 px-3 py-2 dark:border-neutral-800">
          <h2 id="sdk-environment-title" className="text-sm font-medium">SDK environment</h2>
          <Button type="button" size="icon" variant="ghost" aria-label="Copy SDK environment" title="Copy SDK environment" onClick={() => copy(environment)}><HiClipboardDocument className="h-4 w-4" /></Button>
        </div>
        <pre className="overflow-x-auto bg-neutral-50 p-3 font-mono text-xs leading-6 text-neutral-800 dark:bg-neutral-950 dark:text-neutral-200"><code>{environment}</code></pre>
      </section>}
      <dl className="divide-y divide-neutral-200 dark:divide-neutral-800">{rows.map(([label, value]) => <div key={label} className="grid gap-2 py-3 sm:grid-cols-[190px_minmax(0,1fr)_36px]">
        <dt className="text-sm text-neutral-500 dark:text-neutral-400">{label}</dt>
        <dd className="min-w-0 self-center break-all font-mono text-sm">{value}</dd>
        <dd><Button type="button" size="icon" variant="ghost" aria-label={`Copy ${label}`} title={`Copy ${label}`} onClick={() => copy(value)}><HiClipboardDocument className="h-4 w-4" /></Button></dd>
      </div>)}</dl>
    </section>
  </PlainAdminPage>;
}
