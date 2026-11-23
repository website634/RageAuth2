"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { HiArrowPath, HiChevronRight, HiMagnifyingGlass } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Spinner } from "@/components/spinner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { PlainAdminPage } from "../../components/plain-admin-page";
import { errorMessage, v2ApiFetch } from "../api";
import { EmptyState, ErrorNotice, Metric, Section, Status, formatDate, shortId } from "../components";
import type { DeviceBinding, DeviceBindingsResponse, HardwareInventoriesResponse, HardwareInventorySummary } from "../types";

type DeviceRow = {
  userId: string;
  binding?: DeviceBinding;
  inventory?: HardwareInventorySummary;
};

export default function Page() {
  const application = useApplication();
  const [bindings, setBindings] = useState<DeviceBinding[]>([]);
  const [inventories, setInventories] = useState<HardwareInventorySummary[]>([]);
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [bindingResponse, inventoryResponse] = await Promise.all([
        v2ApiFetch<DeviceBindingsResponse>(application.id, "/device-bindings?limit=500"),
        v2ApiFetch<HardwareInventoriesResponse>(application.id, "/hardware-inventory?limit=500")
      ]);
      setBindings(bindingResponse.bindings);
      setInventories(inventoryResponse.inventories);
    } catch (reason) {
      setError(errorMessage(reason, "Failed to load V2 device records"));
    } finally {
      setLoading(false);
    }
  }, [application.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const rows = useMemo(() => {
    const byUser = new Map<string, DeviceRow>();
    for (const binding of bindings) {
      byUser.set(binding.user_id, { userId: binding.user_id, binding });
    }
    for (const inventory of inventories) {
      const row = byUser.get(inventory.user_id) ?? { userId: inventory.user_id };
      byUser.set(inventory.user_id, { ...row, inventory });
    }
    const normalized = query.trim().toLowerCase();
    return Array.from(byUser.values())
      .filter(row => !normalized || row.userId.toLowerCase().includes(normalized) || row.binding?.device_key_id.includes(normalized) || row.inventory?.inventory_digest.includes(normalized))
      .sort((left, right) => (right.inventory?.last_collected_at ?? right.binding?.first_bound_at ?? "").localeCompare(left.inventory?.last_collected_at ?? left.binding?.first_bound_at ?? ""));
  }, [bindings, inventories, query]);

  const attested = inventories.filter(item => item.attestation.assurance === "tpm2" || item.attestation.assurance === "vbs").length;

  return <PlainAdminPage title="V2 Devices">
      <div className="mb-4 grid gap-3 sm:grid-cols-3">
        <Metric label="Device bindings" value={bindings.length} />
        <Metric label="Inventories" value={inventories.length} />
        <Metric label="Hardware attested" value={attested} tone={inventories.length > 0 && attested === inventories.length ? "good" : "neutral"} />
      </div>
      <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative w-full sm:max-w-sm">
          <HiMagnifyingGlass className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[rgb(var(--rage-muted))]" />
          <Input value={query} onChange={event => setQuery(event.target.value)} className="pl-9" placeholder="Search user or device digest" aria-label="Search V2 devices" />
        </div>
        <Button type="button" variant="secondary" onClick={() => void load()} disabled={loading}>
          <HiArrowPath className="mr-2 h-4 w-4" /> Refresh
        </Button>
      </div>
      {error && <div className="mb-4"><ErrorNotice message={error} /></div>}
      <Section title="Device records">
        {loading && rows.length === 0 ? <div className="flex min-h-56 items-center justify-center"><Spinner size="lg" /></div> : rows.length === 0 ? <EmptyState>{query ? "No devices match this search." : "No V2 devices have been bound."}</EmptyState> : <Table>
            <TableHeader><TableRow><TableHead>User</TableHead><TableHead>Device key</TableHead><TableHead>Storage</TableHead><TableHead>Inventory</TableHead><TableHead>Attestation</TableHead><TableHead>Last collected</TableHead><TableHead className="w-10"><span className="sr-only">Open</span></TableHead></TableRow></TableHeader>
            <TableBody>{rows.map(row => <TableRow key={row.userId}>
                <TableCell><Link className="font-medium text-primary-color" href={`/app/admin/v2/devices/${encodeURIComponent(row.userId)}`}>{row.userId}</Link></TableCell>
                <TableCell className="font-mono text-xs" title={row.binding?.device_key_id}>{shortId(row.binding?.device_key_id, 16)}</TableCell>
                <TableCell>{row.binding?.storage_claim ?? "Unbound"}</TableCell>
                <TableCell>{row.inventory ? `${row.inventory.item_count} items, ${row.inventory.collection_profile}` : "Not collected"}</TableCell>
                <TableCell><Status label={row.inventory?.attestation.assurance ?? "none"} tone={row.inventory?.attestation.assurance === "tpm2" || row.inventory?.attestation.assurance === "vbs" ? "good" : row.inventory?.attestation.assurance === "unverified" ? "warning" : "neutral"} /></TableCell>
                <TableCell className="whitespace-nowrap text-xs">{formatDate(row.inventory?.last_collected_at)}</TableCell>
                <TableCell><Link aria-label={`Open ${row.userId}`} href={`/app/admin/v2/devices/${encodeURIComponent(row.userId)}`} className="inline-flex h-8 w-8 items-center justify-center rounded-md hover:bg-primary-color/10"><HiChevronRight className="h-4 w-4" /></Link></TableCell>
              </TableRow>)}</TableBody>
          </Table>}
      </Section>
    </PlainAdminPage>;
}
