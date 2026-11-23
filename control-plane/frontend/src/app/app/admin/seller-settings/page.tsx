"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import { HiArrowPath, HiCheck } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { adminApiFetch } from "@/lib/extra-api";
import { Card, CardSection } from "../components/card";
import { PlainAdminPage } from "../components/plain-admin-page";

type LicenseType = {
  id: string;
  name: string;
  is_active: boolean;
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

type SellerSettingsForm = {
  default_license_type_id: string;
  max_keys_per_generation: string;
  license_generation_cost: string;
  allow_hwid_reset: boolean;
  allow_add_time: boolean;
  allow_view_user_hwid: boolean;
  allow_view_user_ips: boolean;
};

const defaultForm: SellerSettingsForm = {
  default_license_type_id: "",
  max_keys_per_generation: "",
  license_generation_cost: "0.00",
  allow_hwid_reset: true,
  allow_add_time: true,
  allow_view_user_hwid: true,
  allow_view_user_ips: true
};

function toForm(settings: SellerSettings): SellerSettingsForm {
  return {
    default_license_type_id: settings.default_license_type_id || "",
    max_keys_per_generation: settings.max_keys_per_generation?.toString() || "",
    license_generation_cost: (settings.license_generation_cost_cents / 100).toFixed(2),
    allow_hwid_reset: settings.allow_hwid_reset,
    allow_add_time: settings.allow_add_time,
    allow_view_user_hwid: settings.allow_view_user_hwid,
    allow_view_user_ips: settings.allow_view_user_ips
  };
}

function toPayload(form: SellerSettingsForm) {
  return {
    default_license_type_id: form.default_license_type_id || null,
    max_keys_per_generation: form.max_keys_per_generation ? Number(form.max_keys_per_generation) : null,
    license_generation_cost_cents: Math.round(Number(form.license_generation_cost || "0") * 100),
    allow_hwid_reset: form.allow_hwid_reset,
    allow_add_time: form.allow_add_time,
    allow_view_user_hwid: form.allow_view_user_hwid,
    allow_view_user_ips: form.allow_view_user_ips
  };
}

function ToggleRow({
  label,
  checked,
  onChange
}: {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  return <label className="flex items-center gap-2 text-sm">
      <Checkbox checked={checked} onCheckedChange={value => onChange(value === true)} />
      {label}
    </label>;
}

export default function Page() {
  const application = useApplication();
  const [licenseTypes, setLicenseTypes] = useState<LicenseType[]>([]);
  const [form, setForm] = useState<SellerSettingsForm>(defaultForm);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    setError(null);
    setSaved(false);
    try {
      const [settings, types] = await Promise.all([
        adminApiFetch<SellerSettings>(`/applications/${application.id}/seller_settings`),
        adminApiFetch<LicenseType[]>(`/applications/${application.id}/license_types`)
      ]);
      setForm(toForm(settings));
      setLicenseTypes(types.filter(type => type.is_active));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load seller settings");
    } finally {
      setLoading(false);
    }
  }, [application.id]);

  useEffect(() => {
    loadSettings();
  }, [loadSettings]);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError(null);
    setSaved(false);
    try {
      const updated = await adminApiFetch<SellerSettings>(`/applications/${application.id}/seller_settings`, {
        method: "PUT",
        body: JSON.stringify(toPayload(form))
      });
      setForm(toForm(updated));
      setSaved(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save seller settings");
    } finally {
      setSaving(false);
    }
  }

  return <PlainAdminPage title="Seller Settings">
      <div className="mb-4 flex justify-end">
        <Button type="button" variant="secondary" onClick={loadSettings} disabled={loading}>
          <HiArrowPath className="mr-2 h-4 w-4" />
          Refresh
        </Button>
      </div>
      {error && <div className="mb-4 rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950 dark:text-rose-200">{error}</div>}
      {saved && <div className="mb-4 rounded-md border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950 dark:text-emerald-200">Seller settings saved</div>}
      <div className="grid gap-6 xl:grid-cols-[28rem_1fr]">
        <Card>
          <CardSection>
            <form className="space-y-4" onSubmit={save}>
              <div className="space-y-2">
                <Label htmlFor="default-license-type">Default license type</Label>
                <select id="default-license-type" className="flex h-9 w-full rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] px-3 py-1 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary-color/40" value={form.default_license_type_id} onChange={event => setForm(prev => ({
                  ...prev,
                  default_license_type_id: event.target.value
                }))}>
                  <option value="">Require reseller selection</option>
                  {licenseTypes.map(type => <option key={type.id} value={type.id}>{type.name}</option>)}
                </select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="max-keys">Max keys per generation</Label>
                <Input id="max-keys" type="number" min="1" placeholder="No per-generation limit" value={form.max_keys_per_generation} onChange={event => setForm(prev => ({
                  ...prev,
                  max_keys_per_generation: event.target.value
                }))} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="generation-cost">Generation cost per key</Label>
                <Input id="generation-cost" type="number" min="0" step="0.01" value={form.license_generation_cost} onChange={event => setForm(prev => ({
                  ...prev,
                  license_generation_cost: event.target.value
                }))} />
              </div>
              <div className="space-y-3">
                <ToggleRow label="Allow HWID reset" checked={form.allow_hwid_reset} onChange={checked => setForm(prev => ({
                  ...prev,
                  allow_hwid_reset: checked
                }))} />
                <ToggleRow label="Allow add time" checked={form.allow_add_time} onChange={checked => setForm(prev => ({
                  ...prev,
                  allow_add_time: checked
                }))} />
                <ToggleRow label="Show user HWIDs" checked={form.allow_view_user_hwid} onChange={checked => setForm(prev => ({
                  ...prev,
                  allow_view_user_hwid: checked
                }))} />
                <ToggleRow label="Show user IPs" checked={form.allow_view_user_ips} onChange={checked => setForm(prev => ({
                  ...prev,
                  allow_view_user_ips: checked
                }))} />
              </div>
              <Button type="submit" variant="primary" disabled={saving}>
                <HiCheck className="mr-2 h-4 w-4" />
                Save settings
              </Button>
            </form>
          </CardSection>
        </Card>
        <Card>
          <CardSection>
            <h2 className="mb-4 text-sm font-semibold">Reseller preview</h2>
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="rounded-md border border-[rgb(var(--rage-border))] p-3">
                <div className="text-xs text-[rgb(var(--rage-muted))]">Balance</div>
                <div className="text-xl font-semibold">$50.00</div>
              </div>
              <div className="rounded-md border border-[rgb(var(--rage-border))] p-3">
                <div className="text-xs text-[rgb(var(--rage-muted))]">Cost per key</div>
                <div className="text-xl font-semibold">${Number(form.license_generation_cost || "0").toFixed(2)}</div>
              </div>
              <div className="rounded-md border border-[rgb(var(--rage-border))] p-3">
                <div className="text-xs text-[rgb(var(--rage-muted))]">Max batch</div>
                <div className="text-xl font-semibold">{form.max_keys_per_generation || "Unlimited"}</div>
              </div>
            </div>
            <div className="mt-5 overflow-x-auto rounded-md border border-[rgb(var(--rage-border))]">
              <div className="min-w-[44rem]">
                <div className="grid grid-cols-5 gap-2 border-b border-[rgb(var(--rage-border))] bg-primary-color/10 px-3 py-2 text-xs font-medium">
                  <span>User</span>
                  <span>Time left</span>
                  <span>HWID</span>
                  <span>IP</span>
                  <span>Actions</span>
                </div>
                <div className="grid grid-cols-5 gap-2 px-3 py-3 text-xs">
                  <span className="font-medium">demo_user</span>
                  <span>29d 23h</span>
                  <span className="break-all font-mono">{form.allow_view_user_hwid ? "HWID-91A7" : "Hidden"}</span>
                  <span className="break-all font-mono">{form.allow_view_user_ips ? "192.168.4.22" : "Hidden"}</span>
                  <span>{form.allow_hwid_reset ? "Reset HWID" : "No HWID reset"} / {form.allow_add_time ? "Add time" : "No add time"}</span>
                </div>
              </div>
            </div>
          </CardSection>
        </Card>
      </div>
    </PlainAdminPage>;
}
