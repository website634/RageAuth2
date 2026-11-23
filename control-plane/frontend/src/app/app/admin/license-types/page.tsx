"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import { HiArrowPath, HiPlus } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { adminApiFetch } from "@/lib/extra-api";
import { minutesToDHMString } from "@/lib/dhmUtils";
import { Card, CardSection } from "../components/card";
import { PlainAdminPage } from "../components/plain-admin-page";

type LicenseType = {
  id: string;
  application_id: string;
  name: string;
  description: string | null;
  limited_to_minutes: number | null;
  is_credentials_license: boolean;
  is_active: boolean;
};

type LicenseTypeForm = {
  name: string;
  description: string;
  limited_to_minutes: string;
  is_credentials_license: boolean;
  is_active: boolean;
};

const emptyForm: LicenseTypeForm = {
  name: "",
  description: "",
  limited_to_minutes: "",
  is_credentials_license: true,
  is_active: true
};

function toPayload(form: LicenseTypeForm) {
  return {
    name: form.name.trim(),
    description: form.description.trim() || null,
    limited_to_minutes: form.limited_to_minutes ? Number(form.limited_to_minutes) : null,
    is_credentials_license: form.is_credentials_license,
    is_active: form.is_active
  };
}

function durationText(minutes: number | null) {
  return minutes ? minutesToDHMString(minutes) : "Lifetime";
}

export default function Page() {
  const application = useApplication();
  const [licenseTypes, setLicenseTypes] = useState<LicenseType[]>([]);
  const [form, setForm] = useState<LicenseTypeForm>(emptyForm);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadLicenseTypes = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await adminApiFetch<LicenseType[]>(`/applications/${application.id}/license_types`);
      setLicenseTypes(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load license types");
    } finally {
      setLoading(false);
    }
  }, [application.id]);

  useEffect(() => {
    loadLicenseTypes();
  }, [loadLicenseTypes]);

  async function createLicenseType(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await adminApiFetch<LicenseType>(`/applications/${application.id}/license_types`, {
        method: "POST",
        body: JSON.stringify(toPayload(form))
      });
      setForm(emptyForm);
      await loadLicenseTypes();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create license type");
    } finally {
      setSaving(false);
    }
  }

  async function toggleActive(licenseType: LicenseType) {
    setError(null);
    await adminApiFetch<LicenseType>(`/applications/${application.id}/license_types/${licenseType.id}`, {
      method: "PUT",
      body: JSON.stringify({
        name: licenseType.name,
        description: licenseType.description,
        limited_to_minutes: licenseType.limited_to_minutes,
        is_credentials_license: licenseType.is_credentials_license,
        is_active: !licenseType.is_active
      })
    });
    await loadLicenseTypes();
  }

  async function disable(licenseType: LicenseType) {
    setError(null);
    await adminApiFetch<void>(`/applications/${application.id}/license_types/${licenseType.id}`, {
      method: "DELETE"
    });
    await loadLicenseTypes();
  }

  return <PlainAdminPage title="License Types">
      <div className="mb-4 flex justify-end">
        <Button type="button" variant="secondary" onClick={loadLicenseTypes} disabled={loading}>
          <HiArrowPath className="mr-2 h-4 w-4" />
          Refresh
        </Button>
      </div>
      {error && <div className="mb-4 rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950 dark:text-rose-200">{error}</div>}
      <div className="grid gap-6 xl:grid-cols-[24rem_1fr]">
        <Card>
          <CardSection>
            <form className="space-y-4" onSubmit={createLicenseType}>
              <div className="space-y-2">
                <Label htmlFor="license-type-name">Name</Label>
                <Input id="license-type-name" value={form.name} onChange={event => setForm(prev => ({
                  ...prev,
                  name: event.target.value
                }))} required />
              </div>
              <div className="space-y-2">
                <Label htmlFor="license-type-description">Description</Label>
                <Textarea id="license-type-description" value={form.description} onChange={event => setForm(prev => ({
                  ...prev,
                  description: event.target.value
                }))} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="license-type-duration">Duration minutes</Label>
                <Input id="license-type-duration" type="number" min="1" placeholder="Leave empty for lifetime" value={form.limited_to_minutes} onChange={event => setForm(prev => ({
                  ...prev,
                  limited_to_minutes: event.target.value
                }))} />
              </div>
              <label className="flex items-center gap-2 text-sm">
                <Checkbox checked={form.is_credentials_license} onCheckedChange={checked => setForm(prev => ({
                  ...prev,
                  is_credentials_license: checked === true
                }))} />
                Credentials license
              </label>
              <label className="flex items-center gap-2 text-sm">
                <Checkbox checked={form.is_active} onCheckedChange={checked => setForm(prev => ({
                  ...prev,
                  is_active: checked === true
                }))} />
                Active
              </label>
              <Button type="submit" variant="primary" disabled={saving || !form.name.trim()}>
                <HiPlus className="mr-2 h-4 w-4" />
                Add type
              </Button>
            </form>
          </CardSection>
        </Card>
        <Card>
          <CardSection>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Duration</TableHead>
                  <TableHead>Credentials</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="w-44">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {licenseTypes.map(licenseType => <TableRow key={licenseType.id}>
                    <TableCell>
                      <div className="font-medium">{licenseType.name}</div>
                      {licenseType.description && <div className="mt-1 text-xs text-neutral-500 dark:text-neutral-400">{licenseType.description}</div>}
                    </TableCell>
                    <TableCell>{durationText(licenseType.limited_to_minutes)}</TableCell>
                    <TableCell>{licenseType.is_credentials_license ? "Yes" : "No"}</TableCell>
                    <TableCell>{licenseType.is_active ? "Active" : "Disabled"}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-2">
                        <Button type="button" variant="secondary" onClick={() => toggleActive(licenseType)}>
                          {licenseType.is_active ? "Disable" : "Enable"}
                        </Button>
                        {licenseType.is_active && <Button type="button" variant="destructive-outline" onClick={() => disable(licenseType)}>
                            Delete
                          </Button>}
                      </div>
                    </TableCell>
                  </TableRow>)}
                {licenseTypes.length === 0 && <TableRow>
                    <TableCell colSpan={5} className="text-center text-neutral-500">No license types yet</TableCell>
                  </TableRow>}
              </TableBody>
            </Table>
          </CardSection>
        </Card>
      </div>
    </PlainAdminPage>;
}
