"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import { HiArrowLeft, HiEyeSlash, HiTrash } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { PlainAdminPage } from "../../../components/plain-admin-page";
import { ApprovalDialog } from "../../approval-dialog";
import { errorMessage, v2ApiFetch } from "../../api";
import { EmptyState, ErrorNotice, Metric, Section, Status, formatDate, shortId } from "../../components";
import type { ApprovalCredentials, DeviceBinding, DeviceBindingsResponse, HardwareInventoriesResponse, HardwareInventory, HardwareInventoryResponse, HardwareInventorySummary } from "../../types";

export default function Page() {
  const application = useApplication();
  const params = useParams<{ userId: string }>();
  const userId = decodeURIComponent(params.userId);
  const [binding, setBinding] = useState<DeviceBinding | null>(null);
  const [summary, setSummary] = useState<HardwareInventorySummary | null>(null);
  const [inventory, setInventory] = useState<HardwareInventory | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [bindings, inventories] = await Promise.all([
        v2ApiFetch<DeviceBindingsResponse>(application.id, "/device-bindings?limit=500"),
        v2ApiFetch<HardwareInventoriesResponse>(application.id, "/hardware-inventory?limit=500")
      ]);
      setBinding(bindings.bindings.find(item => item.user_id === userId) ?? null);
      setSummary(inventories.inventories.find(item => item.user_id === userId) ?? null);
    } catch (reason) {
      setError(errorMessage(reason, "Failed to load the V2 device"));
    } finally {
      setLoading(false);
    }
  }, [application.id, userId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function readInventory(credentials: ApprovalCredentials) {
    const response = await v2ApiFetch<HardwareInventoryResponse>(application.id, `/hardware-inventory/${encodeURIComponent(userId)}/read`, {
      method: "POST",
      body: JSON.stringify(credentials)
    });
    setInventory(response.inventory);
    setNotice("Sensitive inventory was independently approved and decrypted for this view.");
  }

  async function resetBinding(credentials: ApprovalCredentials) {
    await v2ApiFetch(application.id, `/device-bindings/${encodeURIComponent(userId)}/reset`, {
      method: "POST",
      body: JSON.stringify(credentials)
    });
    setInventory(null);
    setNotice("The V2 device binding and active sessions were reset.");
    await load();
  }

  async function deleteInventory(credentials: ApprovalCredentials) {
    await v2ApiFetch(application.id, `/hardware-inventory/${encodeURIComponent(userId)}/delete`, {
      method: "POST",
      body: JSON.stringify(credentials)
    });
    setInventory(null);
    setNotice("The retained hardware inventory was deleted.");
    await load();
  }

  const groups = useMemo(() => {
    const grouped = new Map<string, HardwareInventory["items"]>();
    for (const item of inventory?.items ?? []) {
      grouped.set(item.category, [...(grouped.get(item.category) ?? []), item]);
    }
    return Array.from(grouped.entries()).sort(([left], [right]) => left.localeCompare(right));
  }, [inventory]);

  if (loading && !binding && !summary) {
    return <PlainAdminPage title="V2 Device"><div className="flex min-h-64 items-center justify-center"><Spinner size="lg" /></div></PlainAdminPage>;
  }

  return <PlainAdminPage title="V2 Device">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <Link href="/app/admin/v2/devices" className="inline-flex items-center text-sm font-medium text-primary-color"><HiArrowLeft className="mr-2 h-4 w-4" />Back to devices</Link>
        <div className="font-mono text-sm">{userId}</div>
      </div>
      {error && <div className="mb-4"><ErrorNotice message={error} /></div>}
      {notice && <div className="mb-4 rounded-md border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950 dark:text-emerald-200">{notice}</div>}
      {!binding && !summary ? <Section title="Device not found"><EmptyState>No V2 device record exists for this user.</EmptyState></Section> : <div className="space-y-5">
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <Metric label="Binding" value={binding ? "Bound" : "None"} tone={binding ? "good" : "neutral"} />
            <Metric label="Key storage" value={binding?.storage_claim ?? "Unknown"} />
            <Metric label="Inventory items" value={summary?.item_count ?? 0} />
            <Metric label="Attestation" value={summary?.attestation.assurance ?? "None"} tone={summary?.attestation.assurance === "tpm2" || summary?.attestation.assurance === "vbs" ? "good" : summary?.attestation.assurance === "unverified" ? "warning" : "neutral"} />
          </div>

          <Section title="Binding and collection metadata">
            <dl className="grid gap-x-6 gap-y-4 p-4 text-sm sm:grid-cols-2 xl:grid-cols-3">
              <Detail label="User ID" value={userId} mono />
              <Detail label="Device key ID" value={binding?.device_key_id ?? summary?.device_key_id ?? "None"} mono />
              <Detail label="Storage claim" value={binding?.storage_claim ?? "None"} />
              <Detail label="First bound" value={formatDate(binding?.first_bound_at)} />
              <Detail label="Inventory digest" value={summary?.inventory_digest ?? "None"} mono />
              <Detail label="Collection profile" value={summary?.collection_profile ?? "None"} />
              <Detail label="Consent version" value={summary?.consent_version ?? "None"} />
              <Detail label="First collected" value={formatDate(summary?.first_collected_at)} />
              <Detail label="Last collected" value={formatDate(summary?.last_collected_at)} />
              <Detail label="Retained until" value={formatDate(summary?.retained_until)} />
              <Detail label="Attestation policy" value={summary?.attestation.policy_id ?? "None"} mono />
              <Detail label="Attestation verdict" value={shortId(summary?.attestation.verdict_id, 20)} mono />
            </dl>
          </Section>

          <Section title="Sensitive hardware inventory" action={inventory ? <Button type="button" variant="ghost" onClick={() => setInventory(null)}><HiEyeSlash className="mr-2 h-4 w-4" />Hide raw data</Button> : undefined}>
            {!inventory ? <div className="flex flex-col items-start gap-3 p-4">
                <p className="max-w-3xl text-sm text-[rgb(var(--rage-muted))]">Raw serial numbers, installed applications, network details, displays, and platform-security measurements remain encrypted until an authorized administrator confirms this read.</p>
                {summary ? <ApprovalDialog title="Authorize sensitive inventory read" description="This action is audited. The primary global administrator may re-authenticate; scoped administrators require a separate approver." actionLabel="View raw inventory" onApprove={readInventory} /> : <span className="text-sm text-[rgb(var(--rage-muted))]">No inventory has been collected.</span>}
              </div> : groups.length === 0 ? <EmptyState>The decrypted inventory contains no items.</EmptyState> : <div className="space-y-5 p-4">
                {groups.map(([category, items]) => <div key={category} className="overflow-hidden rounded-md border border-[rgb(var(--rage-border))]">
                    <div className="flex items-center justify-between border-b border-[rgb(var(--rage-border))] bg-primary-color/5 px-3 py-2">
                      <h3 className="text-sm font-semibold capitalize">{category.replaceAll("_", " ")}</h3>
                      <span className="text-xs text-[rgb(var(--rage-muted))]">{items.length} items</span>
                    </div>
                    <Table><TableHeader><TableRow><TableHead>Instance</TableHead><TableHead>Field</TableHead><TableHead>Value</TableHead><TableHead>Source</TableHead><TableHead>Identifier</TableHead></TableRow></TableHeader>
                      <TableBody>{items.map((item, index) => <TableRow key={`${item.instance}:${item.name}:${index}`}>
                          <TableCell className="font-mono text-xs">{item.instance}</TableCell>
                          <TableCell className="font-medium">{item.name}</TableCell>
                          <TableCell className="min-w-52 break-all font-mono text-xs">{item.value}</TableCell>
                          <TableCell className="text-xs">{item.source}</TableCell>
                          <TableCell><Status label={item.identifier ? "Yes" : "No"} tone={item.identifier ? "warning" : "neutral"} /></TableCell>
                        </TableRow>)}</TableBody>
                    </Table>
                  </div>)}
              </div>}
          </Section>

          <Section title="Administrative actions">
            <div className="flex flex-wrap gap-3 p-4">
              <ApprovalDialog title="Reset V2 device binding" description="This revokes active V2 sessions and requires the loader to bind a device again. V1 records are not involved." actionLabel="Reset device binding" variant="destructive" disabled={!binding} onApprove={resetBinding} />
              <ApprovalDialog title="Delete retained inventory" description="This permanently deletes this V2 encrypted inventory record. The device binding remains unchanged." actionLabel="Delete inventory" variant="destructive" disabled={!summary} onApprove={deleteInventory} />
              {summary && <span className="inline-flex items-center text-xs text-[rgb(var(--rage-muted))]"><HiTrash className="mr-1 h-4 w-4" />Both actions are recorded in the V2 security audit.</span>}
            </div>
          </Section>
        </div>}
    </PlainAdminPage>;
}

function Detail({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return <div className="min-w-0">
      <dt className="text-xs font-medium uppercase text-[rgb(var(--rage-muted))]">{label}</dt>
      <dd className={`mt-1 break-all ${mono ? "font-mono text-xs" : ""}`}>{value}</dd>
    </div>;
}
