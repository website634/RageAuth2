"use client";

import { useCallback, useEffect, useState } from "react";
import { HiArrowPath } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { adminApiFetch } from "@/lib/extra-api";
import { minutesToDHMString } from "@/lib/dhmUtils";
import { Card, CardSection } from "../components/card";
import { PlainAdminPage } from "../components/plain-admin-page";

type AdminAnalytics = {
  summary: {
    total_users: number;
    active_users: number;
    total_licenses: number;
    unused_licenses: number;
    reseller_licenses: number;
    active_resellers: number;
    active_license_types: number;
    active_bans: number;
  };
  daily: {
    date: string;
    users: number;
    licenses: number;
    activations: number;
  }[];
  resellers: {
    id: string;
    name: string;
    username: string;
    is_active: boolean;
    generated_licenses: number;
    activated_licenses: number;
    last_key_created_at: string | null;
  }[];
  users: {
    id: string;
    username: string;
    credentials_type: string;
    is_lifetime: boolean;
    active_until: string | null;
    minutes_left: number | null;
    hardware_ids: unknown;
    gpu_hardware_ids: unknown;
    ip_addresses: unknown;
    last_seen_at: string | null;
  }[];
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

function formatMinutes(minutes: number | null, isLifetime = false) {
  if (isLifetime) {
    return "Lifetime";
  }
  if (!minutes) {
    return "Expired";
  }
  return minutesToDHMString(minutes);
}

function Metric({
  label,
  value
}: {
  label: string;
  value: number;
}) {
  return <Card>
      <CardSection className="space-y-1">
        <div className="text-xs font-medium uppercase tracking-wide text-neutral-500 dark:text-neutral-400">{label}</div>
        <div className="text-2xl font-semibold tabular-nums">{value}</div>
      </CardSection>
    </Card>;
}

export default function Page() {
  const application = useApplication();
  const [analytics, setAnalytics] = useState<AdminAnalytics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAnalytics = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await adminApiFetch<AdminAnalytics>(`/applications/${application.id}/analytics`);
      setAnalytics(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load analytics");
    } finally {
      setLoading(false);
    }
  }, [application.id]);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics]);

  return <PlainAdminPage title="Analytics">
      <div className="mb-4 flex justify-end">
        <Button type="button" variant="secondary" onClick={loadAnalytics} disabled={loading}>
          <HiArrowPath className="mr-2 h-4 w-4" />
          Refresh
        </Button>
      </div>
      {error && <div className="mb-4 rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950 dark:text-rose-200">{error}</div>}
      {analytics && <div className="space-y-6">
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <Metric label="Total users" value={analytics.summary.total_users} />
            <Metric label="Active users" value={analytics.summary.active_users} />
            <Metric label="Total licenses" value={analytics.summary.total_licenses} />
            <Metric label="Unused licenses" value={analytics.summary.unused_licenses} />
            <Metric label="Reseller licenses" value={analytics.summary.reseller_licenses} />
            <Metric label="Active resellers" value={analytics.summary.active_resellers} />
            <Metric label="License types" value={analytics.summary.active_license_types} />
            <Metric label="Active bans" value={analytics.summary.active_bans} />
          </div>
          <Card>
            <CardSection>
              <h2 className="mb-3 text-sm font-semibold">Daily activity</h2>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Date</TableHead>
                    <TableHead>Users</TableHead>
                    <TableHead>Licenses</TableHead>
                    <TableHead>Activations</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {analytics.daily.map(day => <TableRow key={day.date}>
                      <TableCell>{new Date(day.date).toLocaleDateString()}</TableCell>
                      <TableCell>{day.users}</TableCell>
                      <TableCell>{day.licenses}</TableCell>
                      <TableCell>{day.activations}</TableCell>
                    </TableRow>)}
                </TableBody>
              </Table>
            </CardSection>
          </Card>
          <Card>
            <CardSection>
              <h2 className="mb-3 text-sm font-semibold">Resellers</h2>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>Username</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Generated</TableHead>
                    <TableHead>Activated</TableHead>
                    <TableHead>Last key</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {analytics.resellers.map(reseller => <TableRow key={reseller.id}>
                      <TableCell className="font-medium">{reseller.name}</TableCell>
                      <TableCell className="font-mono text-xs">{reseller.username}</TableCell>
                      <TableCell>{reseller.is_active ? "Active" : "Disabled"}</TableCell>
                      <TableCell>{reseller.generated_licenses}</TableCell>
                      <TableCell>{reseller.activated_licenses}</TableCell>
                      <TableCell>{formatDate(reseller.last_key_created_at)}</TableCell>
                    </TableRow>)}
                  {analytics.resellers.length === 0 && <TableRow>
                      <TableCell colSpan={6} className="text-center text-neutral-500">No resellers yet</TableCell>
                    </TableRow>}
                </TableBody>
              </Table>
            </CardSection>
          </Card>
          <Card>
            <CardSection>
              <h2 className="mb-3 text-sm font-semibold">Users</h2>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>User</TableHead>
                    <TableHead>Type</TableHead>
                    <TableHead>Time left</TableHead>
                    <TableHead>HWID</TableHead>
                    <TableHead>GPU HWID</TableHead>
                    <TableHead>IP</TableHead>
                    <TableHead>Last login</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {analytics.users.map(user => <TableRow key={user.id}>
                      <TableCell className="font-medium">{user.username}</TableCell>
                      <TableCell>{user.credentials_type}</TableCell>
                      <TableCell>{formatMinutes(user.minutes_left, user.is_lifetime)}</TableCell>
                      <TableCell className="max-w-[18rem] break-all font-mono text-xs">{parseList(user.hardware_ids).join(", ") || "None"}</TableCell>
                      <TableCell className="max-w-[18rem] break-all font-mono text-xs">{parseList(user.gpu_hardware_ids).join(", ") || "None"}</TableCell>
                      <TableCell className="max-w-[14rem] break-all font-mono text-xs">{parseList(user.ip_addresses).join(", ") || "None"}</TableCell>
                      <TableCell>{formatDate(user.last_seen_at)}</TableCell>
                    </TableRow>)}
                  {analytics.users.length === 0 && <TableRow>
                      <TableCell colSpan={7} className="text-center text-neutral-500">No users yet</TableCell>
                    </TableRow>}
                </TableBody>
              </Table>
            </CardSection>
          </Card>
        </div>}
    </PlainAdminPage>;
}
