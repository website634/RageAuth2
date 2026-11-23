"use client";

import { HiArrowPath } from "react-icons/hi2";
import { Button } from "@/components/ui/button";
import type { License } from "./types";

export function DeveloperLicense({ license, resetHwid, resetting }: { license: License; resetHwid: () => Promise<void>; resetting: boolean }) {
  const rows: [string, string][] = [
    ["License ID", license.id], ["Code", license.code],
    ["Status", license.is_banned ? "Banned" : license.is_frozen ? "Frozen" : license.active_until && new Date(license.active_until).getTime() <= Date.now() ? "Expired" : license.activated_by_user_id ? "Activated" : "Unused"],
    ["Created", new Date(license.created_at).toLocaleString()],
    ["Expires", license.is_lifetime ? "Lifetime" : license.active_until ? new Date(license.active_until).toLocaleString() : "Not activated"],
    ["Duration", license.limited_to_minutes == null ? "Lifetime" : `${license.limited_to_minutes.toLocaleString()} minutes`],
    ["Plan", license.license_type_name || "Custom"], ["Reseller", license.reseller_name || "Admin"],
    ["HWID", license.hardware_ids?.join("\n") || "Not registered"],
    ["GPU ID", license.gpu_hardware_ids?.join("\n") || "Not registered"],
    ["IP addresses", license.known_ip_addresses?.map(item => item.ip_address).join("\n") || "None"],
    ["Note", license.note || "None"]
  ];
  return <section className="max-w-4xl">
    <dl className="divide-y divide-neutral-200 dark:divide-neutral-800">
      {rows.map(([label, value]) => <div key={label} className="grid gap-2 py-3 sm:grid-cols-[160px_minmax(0,1fr)]">
        <dt className="text-sm text-neutral-500 dark:text-neutral-400">{label}</dt>
        <dd className="min-w-0 whitespace-pre-wrap break-all text-sm">{value}</dd>
      </div>)}
    </dl>
    <Button type="button" variant="secondary" className="mt-5 gap-2" disabled={resetting || !license.activated_by_user_id || !license.hardware_ids?.length} onClick={resetHwid}>
      <HiArrowPath className="h-4 w-4" />{resetting ? "Resetting..." : "Reset HWID"}
    </Button>
  </section>;
}
