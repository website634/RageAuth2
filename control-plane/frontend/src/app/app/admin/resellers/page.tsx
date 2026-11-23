"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import { HiArrowPath, HiClipboard, HiPlus } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { adminApiFetch } from "@/lib/extra-api";
import { Card, CardSection } from "../components/card";
import { PlainAdminPage } from "../components/plain-admin-page";

type Reseller = {
  id: string;
  application_id: string;
  name: string;
  username: string;
  is_active: boolean;
  max_keys_total: number | null;
  balance_cents: number;
  total_balance_added_cents: number;
  generated_licenses: number;
  activated_licenses: number;
};

type ResellerForm = {
  name: string;
  username: string;
  password: string;
  max_keys_total: string;
  initial_balance_cents: string;
  is_active: boolean;
};

const emptyForm: ResellerForm = {
  name: "",
  username: "",
  password: "",
  max_keys_total: "",
  initial_balance_cents: "",
  is_active: true
};

function formatMoney(cents: number) {
  return new Intl.NumberFormat(undefined, {
    style: "currency",
    currency: "USD"
  }).format(cents / 100);
}

export default function Page() {
  const application = useApplication();
  const [resellers, setResellers] = useState<Reseller[]>([]);
  const [form, setForm] = useState<ResellerForm>(emptyForm);
  const [origin, setOrigin] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const panelUrl = `${origin}/reseller/login?application_id=${application.id}`;

  useEffect(() => {
    setOrigin(window.location.origin);
  }, []);

  const loadResellers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await adminApiFetch<Reseller[]>(`/applications/${application.id}/resellers`);
      setResellers(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load resellers");
    } finally {
      setLoading(false);
    }
  }, [application.id]);

  useEffect(() => {
    loadResellers();
  }, [loadResellers]);

  async function createReseller(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await adminApiFetch<Reseller>(`/applications/${application.id}/resellers`, {
        method: "POST",
        body: JSON.stringify({
          name: form.name.trim(),
          username: form.username.trim(),
          password: form.password,
          is_active: form.is_active,
          max_keys_total: form.max_keys_total ? Number(form.max_keys_total) : null,
          initial_balance_cents: form.initial_balance_cents ? Math.round(Number(form.initial_balance_cents) * 100) : 0
        })
      });
      setForm(emptyForm);
      await loadResellers();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create reseller");
    } finally {
      setSaving(false);
    }
  }

  async function toggleActive(reseller: Reseller) {
    setError(null);
    await adminApiFetch<Reseller>(`/applications/${application.id}/resellers/${reseller.id}`, {
      method: "PUT",
      body: JSON.stringify({
        name: reseller.name,
        username: reseller.username,
        is_active: !reseller.is_active,
        max_keys_total: reseller.max_keys_total
      })
    });
    await loadResellers();
  }

  async function resetPassword(reseller: Reseller) {
    const password = window.prompt(`New password for ${reseller.username}`);
    if (!password) {
      return;
    }
    setError(null);
    await adminApiFetch<void>(`/applications/${application.id}/resellers/${reseller.id}/password`, {
      method: "POST",
      body: JSON.stringify({
        password
      })
    });
  }

  async function addBalance(reseller: Reseller) {
    const value = window.prompt(`Balance to add for ${reseller.username}`, "10.00");
    if (!value) {
      return;
    }
    const amount = Number(value);
    if (!Number.isFinite(amount) || amount <= 0) {
      setError("Enter a valid positive balance amount");
      return;
    }
    setError(null);
    await adminApiFetch<Reseller>(`/applications/${application.id}/resellers/${reseller.id}/balance`, {
      method: "POST",
      body: JSON.stringify({
        amount_cents: Math.round(amount * 100)
      })
    });
    await loadResellers();
  }

  async function copyPanelUrl() {
    await navigator.clipboard.writeText(panelUrl);
  }

  return <PlainAdminPage title="Resellers">
      <div className="mb-4 flex justify-end">
        <Button type="button" variant="secondary" onClick={loadResellers} disabled={loading}>
          <HiArrowPath className="mr-2 h-4 w-4" />
          Refresh
        </Button>
      </div>
      {error && <div className="mb-4 rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950 dark:text-rose-200">{error}</div>}
      <div className="grid gap-6 xl:grid-cols-[24rem_1fr]">
        <div className="space-y-6">
          <Card>
            <CardSection>
              <form className="space-y-4" onSubmit={createReseller}>
                <div className="space-y-2">
                  <Label htmlFor="reseller-name">Name</Label>
                  <Input id="reseller-name" value={form.name} onChange={event => setForm(prev => ({
                    ...prev,
                    name: event.target.value
                  }))} required />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="reseller-username">Username</Label>
                  <Input id="reseller-username" value={form.username} onChange={event => setForm(prev => ({
                    ...prev,
                    username: event.target.value
                  }))} required />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="reseller-password">Password</Label>
                  <Input id="reseller-password" type="password" value={form.password} onChange={event => setForm(prev => ({
                    ...prev,
                    password: event.target.value
                  }))} required />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="reseller-max-keys">Max keys</Label>
                  <Input id="reseller-max-keys" type="number" min="1" placeholder="Unlimited" value={form.max_keys_total} onChange={event => setForm(prev => ({
                    ...prev,
                    max_keys_total: event.target.value
                  }))} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="reseller-initial-balance">Initial balance</Label>
                  <Input id="reseller-initial-balance" type="number" min="0" step="0.01" placeholder="0.00" value={form.initial_balance_cents} onChange={event => setForm(prev => ({
                    ...prev,
                    initial_balance_cents: event.target.value
                  }))} />
                </div>
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox checked={form.is_active} onCheckedChange={checked => setForm(prev => ({
                    ...prev,
                    is_active: checked === true
                  }))} />
                  Active
                </label>
                <Button type="submit" variant="primary" disabled={saving || !form.name.trim() || !form.username.trim() || form.password.length < 6}>
                  <HiPlus className="mr-2 h-4 w-4" />
                  Add reseller
                </Button>
              </form>
            </CardSection>
          </Card>
          <Card>
            <CardSection>
              <Label htmlFor="reseller-panel-url">Panel URL</Label>
              <div className="mt-2 flex gap-2">
                <Input id="reseller-panel-url" value={panelUrl} readOnly className="font-mono text-xs" />
                <Button type="button" variant="secondary" onClick={copyPanelUrl}>
                  <HiClipboard className="h-4 w-4" />
                </Button>
              </div>
            </CardSection>
          </Card>
        </div>
        <Card>
          <CardSection>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Username</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Balance</TableHead>
                  <TableHead>Keys</TableHead>
                  <TableHead>Activated</TableHead>
                  <TableHead className="w-52">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {resellers.map(reseller => <TableRow key={reseller.id}>
                    <TableCell className="font-medium">{reseller.name}</TableCell>
                    <TableCell className="font-mono text-xs">{reseller.username}</TableCell>
                    <TableCell>{reseller.is_active ? "Active" : "Disabled"}</TableCell>
                    <TableCell>{formatMoney(reseller.balance_cents)}</TableCell>
                    <TableCell>{reseller.generated_licenses} / {reseller.max_keys_total ?? "Unlimited"}</TableCell>
                    <TableCell>{reseller.activated_licenses}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-2">
                        <Button type="button" variant="secondary" onClick={() => toggleActive(reseller)}>
                          {reseller.is_active ? "Disable" : "Enable"}
                        </Button>
                        <Button type="button" variant="secondary" onClick={() => resetPassword(reseller)}>
                          Password
                        </Button>
                        <Button type="button" variant="secondary" onClick={() => addBalance(reseller)}>
                          Add balance
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>)}
                {resellers.length === 0 && <TableRow>
                    <TableCell colSpan={7} className="text-center text-neutral-500">No resellers yet</TableCell>
                  </TableRow>}
              </TableBody>
            </Table>
          </CardSection>
        </Card>
      </div>
    </PlainAdminPage>;
}
