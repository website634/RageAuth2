"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import {
  HiArrowPath,
  HiComputerDesktop,
  HiGlobeAlt,
  HiMagnifyingGlass,
  HiShieldCheck,
  HiShieldExclamation,
} from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { cn } from "@/lib/utils";
import { PlainAdminPage } from "../../components/plain-admin-page";
import { ApprovalDialog } from "../approval-dialog";
import { errorMessage, v2ApiFetch } from "../api";
import {
  EmptyState,
  ErrorNotice,
  Metric,
  Section,
  Status,
  formatDate,
  shortId,
} from "../components";
import type {
  ApprovalCredentials,
  InstalledSoftware,
  InstalledSoftwareResponse,
  SoftwareCategory,
} from "../types";

type SoftwareFilter = "all" | "flagged" | SoftwareCategory;

const filters: Array<{ value: SoftwareFilter; label: string }> = [
  { value: "all", label: "All" },
  { value: "flagged", label: "Highlighted" },
  { value: "antivirus", label: "Antivirus" },
  { value: "vpn", label: "VPN" },
  { value: "anti_cheat", label: "Anti-cheat" },
];

export default function Page() {
  const application = useApplication();
  const [lookup, setLookup] = useState("");
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<SoftwareFilter>("all");
  const [result, setResult] = useState<InstalledSoftwareResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setResult(null);
    setError(null);
    setQuery("");
    setFilter("all");
  }, [application.id]);

  async function fetchInstalledApps(credentials: ApprovalCredentials) {
    const normalized = lookup.trim();
    if (!normalized) {
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const response = await v2ApiFetch<InstalledSoftwareResponse>(
        application.id,
        "/installed-software/read",
        {
          method: "POST",
          body: JSON.stringify({ ...credentials, lookup: normalized }),
        },
      );
      setResult(response);
      setQuery("");
      setFilter("all");
    } catch (reason) {
      setResult(null);
      setError(errorMessage(reason, "Failed to fetch installed applications"));
      throw reason;
    } finally {
      setLoading(false);
    }
  }

  const counts = useMemo(() => {
    const software = result?.software ?? [];
    return {
      highlighted: software.filter((item) => item.categories.length > 0).length,
      antivirus: software.filter((item) =>
        item.categories.includes("antivirus"),
      ).length,
      vpn: software.filter((item) => item.categories.includes("vpn")).length,
      antiCheat: software.filter((item) =>
        item.categories.includes("anti_cheat"),
      ).length,
    };
  }, [result]);

  const visible = useMemo(() => {
    const normalized = query.trim().toLocaleLowerCase();
    return (result?.software ?? []).filter((item) => {
      const matchesFilter =
        filter === "all"
          ? true
          : filter === "flagged"
            ? item.categories.length > 0
            : item.categories.includes(filter);
      if (!matchesFilter) {
        return false;
      }
      if (!normalized) {
        return true;
      }
      return [
        item.name,
        item.version ?? "",
        item.publisher ?? "",
        ...item.matched_products,
      ]
        .join(" ")
        .toLocaleLowerCase()
        .includes(normalized);
    });
  }, [filter, query, result]);

  return (
    <PlainAdminPage title="Fetch User Installed Apps">
      <Section title="User lookup">
        <div className="grid gap-3 p-4 lg:grid-cols-[minmax(0,1fr)_auto] lg:items-end">
          <div className="grid gap-2">
            <Label htmlFor="software-lookup">
              License key, license ID, or V2 user ID
            </Label>
            <div className="relative">
              <HiMagnifyingGlass className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[rgb(var(--rage-muted))]" />
              <Input
                id="software-lookup"
                value={lookup}
                onChange={(event) => setLookup(event.target.value)}
                className="pl-9 font-mono"
                maxLength={255}
                autoComplete="off"
                spellCheck={false}
                placeholder="License key or UUID"
              />
            </div>
          </div>
          <ApprovalDialog
            title="Authorize installed-app inventory read"
            description="This sensitive read is application-scoped and recorded in the V2 security audit."
            actionLabel={loading ? "Fetching..." : "Fetch installed apps"}
            disabled={loading || !lookup.trim()}
            onApprove={fetchInstalledApps}
          />
        </div>
      </Section>

      {error && (
        <div className="mt-4">
          <ErrorNotice message={error} />
        </div>
      )}

      {!result ? (
        <div className="mt-4">
          <Section title="Installed applications">
            <EmptyState>No software inventory is open.</EmptyState>
          </Section>
        </div>
      ) : (
        <div className="mt-4 space-y-4">
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
            <Metric label="Installed apps" value={result.reported_count} />
            <Metric
              label="Highlighted"
              value={counts.highlighted}
              tone={counts.highlighted ? "warning" : "neutral"}
            />
            <Metric
              label="Antivirus"
              value={counts.antivirus}
              tone={counts.antivirus ? "good" : "neutral"}
            />
            <Metric
              label="VPN"
              value={counts.vpn}
              tone={counts.vpn ? "warning" : "neutral"}
            />
            <Metric
              label="Anti-cheat"
              value={counts.antiCheat}
              tone={counts.antiCheat ? "critical" : "neutral"}
            />
          </div>

          <Section
            title="Inventory record"
            action={
              <Button
                type="button"
                variant="ghost"
                onClick={() => setResult(null)}
              >
                <HiArrowPath className="mr-2 h-4 w-4" />
                Clear
              </Button>
            }
          >
            <dl className="grid gap-x-6 gap-y-4 p-4 text-sm sm:grid-cols-2 xl:grid-cols-4">
              <Detail label="V2 user ID" value={result.user_id} mono />
              <Detail
                label="Resolved by"
                value={result.lookup_type.replaceAll("_", " ")}
              />
              <Detail
                label="License ID"
                value={result.license_id ?? "Not returned"}
                mono
              />
              <Detail
                label="Inventory digest"
                value={shortId(result.inventory_digest, 20)}
                mono
              />
              <Detail
                label="Collection profile"
                value={result.collection_profile}
              />
              <Detail
                label="Last collected"
                value={formatDate(result.last_collected_at)}
              />
              <Detail
                label="Retained until"
                value={formatDate(result.retained_until)}
              />
              <div>
                <dt className="text-xs font-medium uppercase text-[rgb(var(--rage-muted))]">
                  Collection
                </dt>
                <dd className="mt-1">
                  <Status
                    label={result.truncated ? "Truncated" : "Complete"}
                    tone={result.truncated ? "warning" : "good"}
                  />
                </dd>
              </div>
            </dl>
            <div className="border-t border-[rgb(var(--rage-border))] px-4 py-3">
              <Link
                className="inline-flex items-center text-sm font-medium text-primary-color"
                href={`/app/admin/v2/devices/${encodeURIComponent(result.user_id)}`}
              >
                <HiComputerDesktop className="mr-2 h-4 w-4" />
                Open device record
              </Link>
            </div>
          </Section>

          <Section
            title="Installed applications"
            action={
              <span className="text-xs text-[rgb(var(--rage-muted))]">
                {visible.length} shown
              </span>
            }
          >
            <div className="flex flex-col gap-3 border-b border-[rgb(var(--rage-border))] p-4 xl:flex-row xl:items-center xl:justify-between">
              <div className="relative w-full xl:max-w-sm">
                <HiMagnifyingGlass className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[rgb(var(--rage-muted))]" />
                <Input
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  className="pl-9"
                  placeholder="Filter software"
                  aria-label="Filter installed software"
                />
              </div>
              <div
                className="grid grid-cols-2 gap-1 rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-bg))] p-1 sm:grid-cols-5"
                role="radiogroup"
                aria-label="Software category filter"
              >
                {filters.map((option) => (
                  <Button
                    key={option.value}
                    type="button"
                    variant={filter === option.value ? "primary" : "ghost"}
                    className="h-8 min-w-24"
                    role="radio"
                    aria-checked={filter === option.value}
                    onClick={() => setFilter(option.value)}
                  >
                    {option.label}
                  </Button>
                ))}
              </div>
            </div>
            {visible.length === 0 ? (
              <EmptyState>
                No installed applications match this filter.
              </EmptyState>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Application</TableHead>
                    <TableHead>Classification</TableHead>
                    <TableHead>Version</TableHead>
                    <TableHead>Publisher</TableHead>
                    <TableHead>Scope</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {visible.map((item) => (
                    <TableRow key={item.instance} className={rowTone(item)}>
                      <TableCell className="min-w-64 align-top">
                        <div className="font-medium">{item.name}</div>
                        {item.matched_products.length > 0 && (
                          <div className="mt-1 text-xs text-[rgb(var(--rage-muted))]">
                            {item.matched_products.join(", ")}
                          </div>
                        )}
                      </TableCell>
                      <TableCell className="min-w-44 align-top">
                        <div className="flex flex-wrap gap-x-4 gap-y-2">
                          {item.categories.length > 0 ? (
                            item.categories.map((category) => (
                              <CategoryStatus
                                key={category}
                                category={category}
                              />
                            ))
                          ) : (
                            <Status label="Standard" />
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="whitespace-nowrap align-top font-mono text-xs">
                        {item.version ?? "Unknown"}
                      </TableCell>
                      <TableCell className="min-w-52 align-top">
                        {item.publisher ?? "Unknown"}
                      </TableCell>
                      <TableCell className="whitespace-nowrap align-top text-xs">
                        {scopeLabel(item.scope)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </Section>
        </div>
      )}
    </PlainAdminPage>
  );
}

function CategoryStatus({ category }: { category: SoftwareCategory }) {
  if (category === "antivirus") {
    return (
      <span className="inline-flex items-center gap-2 whitespace-nowrap text-sm font-medium text-emerald-700 dark:text-emerald-300">
        <HiShieldCheck className="h-4 w-4" />
        Antivirus
      </span>
    );
  }
  if (category === "vpn") {
    return (
      <span className="inline-flex items-center gap-2 whitespace-nowrap text-sm font-medium text-sky-700 dark:text-sky-300">
        <HiGlobeAlt className="h-4 w-4" />
        VPN
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap text-sm font-medium text-rose-700 dark:text-rose-300">
      <HiShieldExclamation className="h-4 w-4" />
      Anti-cheat
    </span>
  );
}

function rowTone(item: InstalledSoftware) {
  return cn(
    item.categories.includes("anti_cheat") &&
      "bg-rose-500/5 hover:bg-rose-500/10",
    !item.categories.includes("anti_cheat") &&
      item.categories.includes("vpn") &&
      "bg-sky-500/5 hover:bg-sky-500/10",
    item.categories.length === 1 &&
      item.categories.includes("antivirus") &&
      "bg-emerald-500/5 hover:bg-emerald-500/10",
  );
}

function scopeLabel(scope: string) {
  const labels: Record<string, string> = {
    machine_x64: "Machine (64-bit)",
    machine_x86: "Machine (32-bit)",
    user: "Current user",
  };
  return labels[scope] ?? scope;
}

function Detail({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium uppercase text-[rgb(var(--rage-muted))]">
        {label}
      </dt>
      <dd className={cn("mt-1 break-all", mono && "font-mono text-xs")}>
        {value}
      </dd>
    </div>
  );
}
