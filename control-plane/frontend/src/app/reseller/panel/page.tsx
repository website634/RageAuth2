"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { useRouter } from "next/navigation";
import { HiArrowPath, HiClipboard, HiCog8Tooth, HiKey, HiPlus, HiPower, HiUser } from "react-icons/hi2";
import { BrandLogo } from "@/components/brand-logo";
import { ThemeSettingsControl } from "@/components/theme-settings-control";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { clearResellerToken, getResellerToken, resellerApiFetch } from "@/lib/extra-api";
import { minutesToDHMString } from "@/lib/dhmUtils";

type ResellerMe = {
  id: string;
  application_id: string;
  name: string;
  username: string;
  max_keys_total: number | null;
  balance_cents: number;
};

type LicenseType = {
  id: string;
  name: string;
  description: string | null;
  limited_to_minutes: number | null;
  is_credentials_license: boolean;
};

type License = {
  id: string;
  code: string;
  is_credentials_license: boolean;
  limited_to_minutes: number | null;
  activated: boolean;
  created_at: string;
  license_type_name: string | null;
  activated_by_user_id: string | null;
};

type ResellerAnalytics = {
  summary: {
    total_licenses: number;
    unused_licenses: number;
    activated_licenses: number;
    total_users: number;
    active_users: number;
  };
  daily: {
    date: string;
    licenses: number;
    activations: number;
  }[];
  users: ResellerUser[];
};

type SellerSettings = {
  application_id: string;
  default_license_type_id: string | null;
  max_keys_per_generation: number | null;
  license_generation_cost_cents: number;
  allow_hwid_reset: boolean;
  allow_add_time: boolean;
  allow_view_user_hwid: boolean;
  allow_view_user_ips: boolean;
};

type ResellerUser = {
  id: string;
  username: string;
  credentials_type: string;
  allowed_number_of_devices: number;
  allowed_number_of_simultaneous_sessions: number;
  is_lifetime: boolean;
  active_until: string | null;
  minutes_left: number | null;
  hardware_ids: unknown;
  gpu_hardware_ids: unknown;
  ip_addresses: unknown;
  last_seen_at: string | null;
  reseller_license_count: number;
  online: boolean;
  presence_status: "online" | "offline";
  session_last_seen_at: string | null;
  offline_since: string | null;
  session_count: number;
  presence_timeout_seconds: number;
};

function parseList(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.map(String);
  }
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      if (Array.isArray(parsed)) {
        return parsed.map(String);
      }
    } catch {
      return value ? [value] : [];
    }
  }
  return [];
}

function formatDate(value: string | null) {
  if (!value) {
    return "Never";
  }
  return new Date(value).toLocaleString();
}

function Presence({ user }: { user: ResellerUser }) {
  return <div className="min-w-32">
      <div className="flex items-center gap-2 font-medium">
        <span className={`h-2 w-2 rounded-full ${user.online ? "bg-emerald-500" : "bg-neutral-400 dark:bg-neutral-600"}`} />
        {user.online ? "Online" : "Offline"}
      </div>
      <div className="mt-1 text-xs text-neutral-500 dark:text-neutral-400">
        {user.online ? `Seen ${formatDate(user.session_last_seen_at)}` : user.offline_since ? `Since ${formatDate(user.offline_since)}` : "No active session"}
      </div>
    </div>;
}

function formatMinutes(minutes: number | null, isLifetime = false) {
  if (isLifetime) {
    return "Lifetime";
  }
  if (!minutes) {
    return "Expired";
  }
  return minutesToDHMString(minutes);
}

function formatMoney(cents: number) {
  return new Intl.NumberFormat(undefined, {
    style: "currency",
    currency: "USD"
  }).format(cents / 100);
}

function PanelCard({
  children,
  className = ""
}: {
  children: ReactNode;
  className?: string;
}) {
  return <section className={`min-w-0 overflow-hidden rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] shadow-md shadow-primary-color/10 ${className}`}>{children}</section>;
}

function PanelSection({
  children,
  className = ""
}: {
  children: ReactNode;
  className?: string;
}) {
  return <div className={`min-w-0 p-5 ${className}`}>{children}</div>;
}

function Metric({
  label,
  value
}: {
  label: string;
  value: number;
}) {
  return <PanelCard>
      <PanelSection className="space-y-1">
        <div className="text-xs font-medium uppercase tracking-wide text-neutral-500 dark:text-neutral-400">{label}</div>
        <div className="text-2xl font-semibold tabular-nums">{value}</div>
      </PanelSection>
    </PanelCard>;
}

export default function Page() {
  const router = useRouter();
  const [me, setMe] = useState<ResellerMe | null>(null);
  const [licenseTypes, setLicenseTypes] = useState<LicenseType[]>([]);
  const [sellerSettings, setSellerSettings] = useState<SellerSettings | null>(null);
  const [analytics, setAnalytics] = useState<ResellerAnalytics | null>(null);
  const [licenses, setLicenses] = useState<License[]>([]);
  const [licenseTypeId, setLicenseTypeId] = useState("");
  const [count, setCount] = useState("1");
  const [generatedCodes, setGeneratedCodes] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showSettings, setShowSettings] = useState(false);
  const requestedCount = Number(count) || 0;
  const estimatedCost = (sellerSettings?.license_generation_cost_cents ?? 0) * requestedCount;
  const exceedsBatchLimit = sellerSettings?.max_keys_per_generation ? requestedCount > sellerSettings.max_keys_per_generation : false;
  const exceedsBalance = me ? estimatedCost > me.balance_cents : false;

  const loadPanel = useCallback(async () => {
    if (!getResellerToken()) {
      router.push("/reseller/login");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [meData, typeData, settingsData, analyticsData, licenseData] = await Promise.all([
        resellerApiFetch<ResellerMe>("/me"),
        resellerApiFetch<LicenseType[]>("/license_types"),
        resellerApiFetch<SellerSettings>("/settings"),
        resellerApiFetch<ResellerAnalytics>("/analytics"),
        resellerApiFetch<License[]>("/licenses")
      ]);
      setMe(meData);
      setLicenseTypes(typeData);
      setSellerSettings(settingsData);
      setAnalytics(analyticsData);
      setLicenses(licenseData);
      setLicenseTypeId(current => current || settingsData.default_license_type_id || typeData[0]?.id || "");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load reseller panel");
      if (!getResellerToken()) {
        router.push("/reseller/login");
      }
    } finally {
      setLoading(false);
    }
  }, [router]);

  const refreshUserPresence = useCallback(async () => {
    if (!getResellerToken()) {
      return;
    }
    try {
      const users = await resellerApiFetch<ResellerUser[]>("/users");
      setAnalytics(current => current ? { ...current, users } : current);
    } catch {
      // Keep the last known state; the next interval retries without interrupting work.
    }
  }, []);

  useEffect(() => {
    void loadPanel();
    const refreshTimer = window.setInterval(() => {
      void refreshUserPresence();
    }, 15000);
    return () => window.clearInterval(refreshTimer);
  }, [loadPanel, refreshUserPresence]);

  function logout() {
    clearResellerToken();
    router.push("/reseller/login");
  }

  async function generate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError(null);
    setGeneratedCodes([]);
    try {
      const result = await resellerApiFetch<{
        codes: string[];
        count: number;
        cost_cents: number;
      }>("/licenses/generate", {
        method: "POST",
        body: JSON.stringify({
          license_type_id: licenseTypeId || null,
          count: Number(count)
        })
      });
      setGeneratedCodes(result.codes);
      await loadPanel();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate keys");
    } finally {
      setSaving(false);
    }
  }

  async function resetHwid(user: ResellerUser) {
    if (!window.confirm(`Reset HWID for ${user.username}?`)) {
      return;
    }
    await resellerApiFetch<void>(`/users/${user.id}/reset_hwid`, {
      method: "POST"
    });
    await loadPanel();
  }

  async function addTime(user: ResellerUser) {
    const value = window.prompt(`Minutes to add for ${user.username}`, "1440");
    if (!value) {
      return;
    }
    const minutes = Number(value);
    if (!Number.isFinite(minutes) || minutes <= 0) {
      setError("Enter a valid positive minute amount");
      return;
    }
    await resellerApiFetch(`/users/${user.id}/add_time`, {
      method: "POST",
      body: JSON.stringify({
        minutes
      })
    });
    await loadPanel();
  }

  async function copyCodes(codes: string[]) {
    await navigator.clipboard.writeText(codes.join("\n"));
  }

  return <main className="min-h-screen bg-[rgb(var(--rage-bg))] px-4 py-5 md:px-6">
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <BrandLogo markClassName="h-11 w-11 rounded-xl" textClassName="text-xl" />
          <div>
            <h1 className="text-xl font-semibold">Reseller Panel</h1>
            {me && <div className="mt-1 text-sm text-[rgb(var(--rage-muted))]">{me.name} - {me.username}</div>}
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant={showSettings ? "primary" : "secondary"} onClick={() => setShowSettings(value => !value)}>
            <HiCog8Tooth className="mr-2 h-4 w-4" />
            Settings
          </Button>
          <Button type="button" variant="secondary" onClick={loadPanel} disabled={loading}>
            <HiArrowPath className="mr-2 h-4 w-4" />
            Refresh
          </Button>
          <Button type="button" variant="secondary" onClick={logout}>
            <HiPower className="mr-2 h-4 w-4" />
            Logout
          </Button>
        </div>
      </div>
      {error && <div className="mb-4 rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950 dark:text-rose-200">{error}</div>}
      {showSettings && <PanelCard className="mb-6">
          <PanelSection>
            <ThemeSettingsControl />
          </PanelSection>
        </PanelCard>}
      {analytics && <div className="space-y-6">
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
            <Metric label="Generated" value={analytics.summary.total_licenses} />
            <Metric label="Unused" value={analytics.summary.unused_licenses} />
            <Metric label="Activated" value={analytics.summary.activated_licenses} />
            <Metric label="Users" value={analytics.summary.total_users} />
            <Metric label="Active users" value={analytics.summary.active_users} />
          </div>
          {me && sellerSettings && <div className="grid gap-3 sm:grid-cols-3">
              <PanelCard>
                <PanelSection className="space-y-1">
                  <div className="text-xs font-medium uppercase tracking-wide text-neutral-500 dark:text-neutral-400">Balance</div>
                  <div className="text-2xl font-semibold tabular-nums">{formatMoney(me.balance_cents)}</div>
                </PanelSection>
              </PanelCard>
              <PanelCard>
                <PanelSection className="space-y-1">
                  <div className="text-xs font-medium uppercase tracking-wide text-neutral-500 dark:text-neutral-400">Cost per key</div>
                  <div className="text-2xl font-semibold tabular-nums">{formatMoney(sellerSettings.license_generation_cost_cents)}</div>
                </PanelSection>
              </PanelCard>
              <PanelCard>
                <PanelSection className="space-y-1">
                  <div className="text-xs font-medium uppercase tracking-wide text-neutral-500 dark:text-neutral-400">Max batch</div>
                  <div className="text-2xl font-semibold tabular-nums">{sellerSettings.max_keys_per_generation ?? 250}</div>
                </PanelSection>
              </PanelCard>
            </div>}
          <div className="grid min-w-0 gap-6 xl:grid-cols-[24rem_1fr]">
            <div className="min-w-0 space-y-6">
              <PanelCard>
                <PanelSection>
                  <form className="space-y-4" onSubmit={generate}>
                    <div className="flex items-center gap-2">
                      <HiKey className="h-5 w-5 text-primary-color" />
                      <h2 className="text-sm font-semibold">Generate keys</h2>
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="license-type">License type</Label>
                      <select id="license-type" className="flex h-9 w-full rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] px-3 py-1 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-color/40" value={licenseTypeId} onChange={event => setLicenseTypeId(event.target.value)}>
                        {licenseTypes.map(licenseType => <option key={licenseType.id} value={licenseType.id}>
                            {licenseType.name} - {formatMinutes(licenseType.limited_to_minutes)}
                          </option>)}
                      </select>
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="key-count">Count</Label>
                      <Input id="key-count" type="number" min="1" max={sellerSettings?.max_keys_per_generation ?? 250} value={count} onChange={event => setCount(event.target.value)} />
                    </div>
                    {sellerSettings && <div className="rounded-md border border-[rgb(var(--rage-border))] bg-primary-color/10 px-3 py-2 text-xs text-[rgb(var(--rage-muted))]">
                        Estimated cost: {formatMoney(estimatedCost)}
                      </div>}
                    {exceedsBatchLimit && <div className="text-xs text-rose-600 dark:text-rose-300">This exceeds the max batch size.</div>}
                    {exceedsBalance && <div className="text-xs text-rose-600 dark:text-rose-300">Insufficient balance for this generation.</div>}
                    <Button type="submit" variant="primary" disabled={saving || !licenseTypeId || requestedCount < 1 || exceedsBatchLimit || exceedsBalance}>
                      <HiPlus className="mr-2 h-4 w-4" />
                      Generate
                    </Button>
                  </form>
                </PanelSection>
              </PanelCard>
              {generatedCodes.length > 0 && <PanelCard>
                  <PanelSection>
                    <div className="mb-3 flex items-center justify-between gap-2">
                      <h2 className="text-sm font-semibold">Generated keys</h2>
                      <Button type="button" variant="secondary" onClick={() => copyCodes(generatedCodes)}>
                        <HiClipboard className="mr-2 h-4 w-4" />
                        Copy
                      </Button>
                    </div>
                    <div className="max-h-64 space-y-1 overflow-auto font-mono text-xs">
                      {generatedCodes.map(code => <div key={code} className="rounded bg-primary-color/10 px-2 py-1">{code}</div>)}
                    </div>
                  </PanelSection>
                </PanelCard>}
            </div>
            <PanelCard>
              <PanelSection>
                <h2 className="mb-3 text-sm font-semibold">Recent keys</h2>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Code</TableHead>
                      <TableHead>Type</TableHead>
                      <TableHead>Duration</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Created</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {licenses.slice(0, 25).map(license => <TableRow key={license.id}>
                        <TableCell className="font-mono text-xs">{license.code}</TableCell>
                        <TableCell>{license.license_type_name || "Custom"}</TableCell>
                        <TableCell>{formatMinutes(license.limited_to_minutes)}</TableCell>
                        <TableCell>{license.activated ? "Activated" : "Unused"}</TableCell>
                        <TableCell>{formatDate(license.created_at)}</TableCell>
                      </TableRow>)}
                    {licenses.length === 0 && <TableRow>
                        <TableCell colSpan={5} className="text-center text-neutral-500">No keys yet</TableCell>
                      </TableRow>}
                  </TableBody>
                </Table>
              </PanelSection>
            </PanelCard>
          </div>
          <PanelCard>
            <PanelSection>
              <div className="mb-3 flex items-center gap-2">
                <HiUser className="h-5 w-5 text-primary-color" />
                <h2 className="text-sm font-semibold">Users</h2>
              </div>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>User</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Time left</TableHead>
                    <TableHead>HWID</TableHead>
                    <TableHead>GPU HWID</TableHead>
                    <TableHead>IP</TableHead>
                    <TableHead>Last login</TableHead>
                    <TableHead className="w-44">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {analytics.users.map(user => <TableRow key={user.id}>
                      <TableCell className="font-medium">{user.username}</TableCell>
                      <TableCell><Presence user={user} /></TableCell>
                      <TableCell>{formatMinutes(user.minutes_left, user.is_lifetime)}</TableCell>
                      <TableCell className="max-w-[18rem] break-all font-mono text-xs">{sellerSettings?.allow_view_user_hwid === false ? "Hidden" : parseList(user.hardware_ids).join(", ") || "None"}</TableCell>
                      <TableCell className="max-w-[18rem] break-all font-mono text-xs">{sellerSettings?.allow_view_user_hwid === false ? "Hidden" : parseList(user.gpu_hardware_ids).join(", ") || "None"}</TableCell>
                      <TableCell className="max-w-[14rem] break-all font-mono text-xs">{sellerSettings?.allow_view_user_ips === false ? "Hidden" : parseList(user.ip_addresses).join(", ") || "None"}</TableCell>
                      <TableCell>{formatDate(user.last_seen_at)}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-2">
                          <Button type="button" variant="secondary" onClick={() => resetHwid(user)} disabled={sellerSettings?.allow_hwid_reset === false}>
                            Reset HWID
                          </Button>
                          <Button type="button" variant="secondary" onClick={() => addTime(user)} disabled={user.is_lifetime || sellerSettings?.allow_add_time === false}>
                            Add time
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>)}
                  {analytics.users.length === 0 && <TableRow>
                      <TableCell colSpan={8} className="text-center text-neutral-500">No users yet</TableCell>
                    </TableRow>}
                </TableBody>
              </Table>
            </PanelSection>
          </PanelCard>
        </div>}
    </main>;
}
