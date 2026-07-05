import { getSession, signOut } from "next-auth/react";
import { API_URL, RESELLER_API_URL } from "@/constants";

async function readResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const message = await res.text();
    throw new Error(message || `${res.status} ${res.statusText}`);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export async function adminApiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const session = await getSession();
  const headers = new Headers(init.headers);
  headers.set("Content-Type", "application/json");
  if (session?.accessToken) {
    headers.set("Authorization", `Bearer ${session.accessToken}`);
  }
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers
  });
  if (res.status === 401) {
    signOut({
      callbackUrl: "/auth/login?logout_reason=token_expired"
    });
  }
  return readResponse<T>(res);
}

export function getResellerToken() {
  if (typeof window === "undefined") {
    return null;
  }
  return window.localStorage.getItem("authgate_reseller_token");
}

export function setResellerToken(token: string) {
  window.localStorage.setItem("authgate_reseller_token", token);
}

export function clearResellerToken() {
  window.localStorage.removeItem("authgate_reseller_token");
}

export async function resellerApiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getResellerToken();
  const headers = new Headers(init.headers);
  headers.set("Content-Type", "application/json");
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const res = await fetch(`${RESELLER_API_URL}${path}`, {
    ...init,
    headers
  });
  if (res.status === 401) {
    clearResellerToken();
  }
  return readResponse<T>(res);
}
