"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { HiArrowRightOnRectangle } from "react-icons/hi2";
import { RESELLER_API_URL } from "@/constants";
import { BrandLogo } from "@/components/brand-logo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { setResellerToken } from "@/lib/extra-api";

const RESELLER_APPLICATION_ID_KEY = "rageauth_reseller_application_id";
const LEGACY_RESELLER_APPLICATION_ID_KEY = "authgate_reseller_application_id";

type ResellerTokenResponse = {
  access_token: string;
  token_type: string;
  expires_in: number;
  reseller: {
    id: string;
    application_id: string;
    name: string;
    username: string;
    max_keys_total: number | null;
  };
};

export default function Page() {
  const router = useRouter();
  const [applicationId, setApplicationId] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const storedApplicationId = window.localStorage.getItem(RESELLER_APPLICATION_ID_KEY);
    const legacyApplicationId = window.localStorage.getItem(LEGACY_RESELLER_APPLICATION_ID_KEY);
    if (!storedApplicationId && legacyApplicationId) {
      window.localStorage.setItem(RESELLER_APPLICATION_ID_KEY, legacyApplicationId);
      window.localStorage.removeItem(LEGACY_RESELLER_APPLICATION_ID_KEY);
    }
    setApplicationId(params.get("application_id") || storedApplicationId || legacyApplicationId || "");
  }, []);

  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`${RESELLER_API_URL}/auth/token`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          application_id: applicationId,
          username,
          password
        })
      });
      if (!res.ok) {
        throw new Error(await res.text());
      }
      const data = (await res.json()) as ResellerTokenResponse;
      setResellerToken(data.access_token);
      window.localStorage.setItem(RESELLER_APPLICATION_ID_KEY, data.reseller.application_id);
      window.localStorage.removeItem(LEGACY_RESELLER_APPLICATION_ID_KEY);
      router.push("/reseller/panel");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setLoading(false);
    }
  }

  return <main className="flex min-h-screen items-center justify-center px-4 py-8">
      <form onSubmit={login} className="w-full max-w-sm rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-5 shadow-md shadow-primary-color/10">
        <div className="mb-5 space-y-4">
          <BrandLogo markClassName="h-10 w-10" textClassName="text-2xl" priority />
          <h1 className="text-xl font-semibold">Reseller Login</h1>
        </div>
        {error && <div className="mb-4 rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950 dark:text-rose-200">{error}</div>}
        <div className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="application-id">Application ID</Label>
            <Input id="application-id" value={applicationId} onChange={event => setApplicationId(event.target.value)} required />
          </div>
          <div className="space-y-2">
            <Label htmlFor="username">Username</Label>
            <Input id="username" value={username} onChange={event => setUsername(event.target.value)} required />
          </div>
          <div className="space-y-2">
            <Label htmlFor="password">Password</Label>
            <Input id="password" type="password" value={password} onChange={event => setPassword(event.target.value)} required />
          </div>
          <Button type="submit" variant="primary" className="w-full" disabled={loading || !applicationId || !username || !password}>
            <HiArrowRightOnRectangle className="mr-2 h-4 w-4" />
            Log in
          </Button>
        </div>
      </form>
    </main>;
}
