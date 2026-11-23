"use client";

import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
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
import { Card, CardSection } from "./card";
import { PlainAdminPage } from "./plain-admin-page";

type FieldType = "text" | "textarea" | "number" | "checkbox" | "tags" | "json" | "datetime";
type ColumnType = "text" | "date" | "duration" | "money" | "boolean" | "json";

export type PlatformField = {
  name: string;
  label: string;
  type: FieldType;
  required?: boolean;
  placeholder?: string;
  defaultValue?: string | boolean;
};

export type PlatformColumn = {
  key: string;
  label: string;
  type?: ColumnType;
};

type ResourceRow = Record<string, unknown> & {
  id?: string;
};

type Props = {
  title: string;
  endpoint: string;
  fields?: PlatformField[];
  columns: PlatformColumn[];
  emptyMessage: string;
  deleteLabel?: string | null;
  createdSecretKey?: string;
};

function defaultForm(fields: PlatformField[]) {
  return fields.reduce<Record<string, string | boolean>>((acc, field) => {
    if (typeof field.defaultValue !== "undefined") {
      acc[field.name] = field.defaultValue;
    } else if (field.type === "checkbox") {
      acc[field.name] = false;
    } else if (field.type === "json") {
      acc[field.name] = "{}";
    } else {
      acc[field.name] = "";
    }
    return acc;
  }, {});
}

function parseField(field: PlatformField, value: string | boolean) {
  if (field.type === "checkbox") {
    return value === true;
  }
  const stringValue = String(value).trim();
  if (field.type === "number") {
    return stringValue ? Number(stringValue) : null;
  }
  if (field.type === "tags") {
    return stringValue.split(",").map(item => item.trim()).filter(Boolean);
  }
  if (field.type === "json") {
    return stringValue ? JSON.parse(stringValue) : {};
  }
  if (field.type === "datetime") {
    return stringValue ? new Date(stringValue).toISOString() : null;
  }
  return stringValue || null;
}

function renderValue(row: ResourceRow, column: PlatformColumn) {
  const value = row[column.key];
  if (value === null || typeof value === "undefined" || value === "") {
    return "None";
  }
  if (column.type === "date") {
    return new Date(String(value)).toLocaleString();
  }
  if (column.type === "duration") {
    return typeof value === "number" ? minutesToDHMString(value) : "Lifetime";
  }
  if (column.type === "money") {
    const currency = typeof row.currency === "string" ? row.currency : "USD";
    return new Intl.NumberFormat(undefined, {
      style: "currency",
      currency
    }).format(Number(value) / 100);
  }
  if (column.type === "boolean") {
    return value ? "Yes" : "No";
  }
  if (column.type === "json" || Array.isArray(value) || typeof value === "object") {
    return <code className="break-all text-xs">{JSON.stringify(value)}</code>;
  }
  return String(value);
}

export function PlatformResourcePage({
  title,
  endpoint,
  fields = [],
  columns,
  emptyMessage,
  deleteLabel = "Disable",
  createdSecretKey
}: Props) {
  const application = useApplication();
  const [rows, setRows] = useState<ResourceRow[]>([]);
  const [form, setForm] = useState<Record<string, string | boolean>>(() => defaultForm(fields));
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [createdSecret, setCreatedSecret] = useState<string | null>(null);

  const formDefaults = useMemo(() => defaultForm(fields), [fields]);

  const loadRows = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await adminApiFetch<ResourceRow[]>(`/applications/${application.id}/${endpoint}`);
      setRows(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to load ${title.toLowerCase()}`);
    } finally {
      setLoading(false);
    }
  }, [application.id, endpoint, title]);

  useEffect(() => {
    loadRows();
  }, [loadRows]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError(null);
    setCreatedSecret(null);
    try {
      const payload = fields.reduce<Record<string, unknown>>((acc, field) => {
        acc[field.name] = parseField(field, form[field.name]);
        return acc;
      }, {});
      const created = await adminApiFetch<ResourceRow>(`/applications/${application.id}/${endpoint}`, {
        method: "POST",
        body: JSON.stringify(payload)
      });
      if (createdSecretKey && typeof created[createdSecretKey] === "string") {
        setCreatedSecret(created[createdSecretKey] as string);
      }
      setForm(formDefaults);
      await loadRows();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to save ${title.toLowerCase()}`);
    } finally {
      setSaving(false);
    }
  }

  async function deleteRow(row: ResourceRow) {
    if (!row.id) {
      return;
    }
    setError(null);
    await adminApiFetch<void>(`/applications/${application.id}/${endpoint}/${row.id}`, {
      method: "DELETE"
    });
    await loadRows();
  }

  return <PlainAdminPage title={title}>
      <div className="mb-4 flex justify-end">
        <Button type="button" variant="secondary" onClick={loadRows} disabled={loading}>
          <HiArrowPath className="mr-2 h-4 w-4" />
          Refresh
        </Button>
      </div>
      {error && <div className="mb-4 rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950 dark:text-rose-200">{error}</div>}
      {createdSecret && <div className="mb-4 rounded-md border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950 dark:text-emerald-100">
          Created secret: <code className="break-all">{createdSecret}</code>
        </div>}
      <div className={fields.length ? "grid gap-6 xl:grid-cols-[24rem_1fr]" : "grid gap-6"}>
        {fields.length > 0 && <Card>
            <CardSection>
              <form className="space-y-4" onSubmit={submit}>
                {fields.map(field => <div key={field.name} className="space-y-2">
                    {field.type === "checkbox" ? <label className="flex items-center gap-2 text-sm">
                        <Checkbox checked={form[field.name] === true} onCheckedChange={checked => setForm(prev => ({
                          ...prev,
                          [field.name]: checked === true
                        }))} />
                        {field.label}
                      </label> : <>
                        <Label htmlFor={`${endpoint}-${field.name}`}>{field.label}</Label>
                        {field.type === "textarea" || field.type === "json" ? <Textarea id={`${endpoint}-${field.name}`} value={String(form[field.name])} placeholder={field.placeholder} onChange={event => setForm(prev => ({
                          ...prev,
                          [field.name]: event.target.value
                        }))} required={field.required} /> : <Input id={`${endpoint}-${field.name}`} type={field.type === "number" ? "number" : field.type === "datetime" ? "datetime-local" : "text"} value={String(form[field.name])} placeholder={field.placeholder} onChange={event => setForm(prev => ({
                          ...prev,
                          [field.name]: event.target.value
                        }))} required={field.required} />}
                      </>}
                  </div>)}
                <Button type="submit" variant="primary" disabled={saving}>
                  <HiPlus className="mr-2 h-4 w-4" />
                  Add
                </Button>
              </form>
            </CardSection>
          </Card>}
        <Card>
          <CardSection>
            <Table>
              <TableHeader>
                <TableRow>
                  {columns.map(column => <TableHead key={column.key}>{column.label}</TableHead>)}
                  {deleteLabel && <TableHead className="w-28">Actions</TableHead>}
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map(row => <TableRow key={row.id || JSON.stringify(row)}>
                    {columns.map(column => <TableCell key={column.key} className={column.type === "json" ? "max-w-[20rem]" : undefined}>{renderValue(row, column)}</TableCell>)}
                    {deleteLabel && <TableCell>
                        {row.id ? <Button type="button" variant="secondary" onClick={() => deleteRow(row)}>
                            {deleteLabel}
                          </Button> : "None"}
                      </TableCell>}
                  </TableRow>)}
                {rows.length === 0 && <TableRow>
                    <TableCell colSpan={columns.length + (deleteLabel ? 1 : 0)} className="text-center text-neutral-500">{emptyMessage}</TableCell>
                  </TableRow>}
              </TableBody>
            </Table>
          </CardSection>
        </Card>
      </div>
    </PlainAdminPage>;
}
