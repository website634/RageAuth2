import { getSession, signOut } from "next-auth/react";
import { API_URL, RESELLER_API_URL } from "@/constants";
import { publicPath } from "@/lib/public-path";

const RESELLER_TOKEN_KEY = "rageauth_reseller_token";
const LEGACY_RESELLER_TOKEN_KEY = "authgate_reseller_token";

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
      callbackUrl: publicPath("/auth/login?logout_reason=token_expired")
    });
  }
  return readResponse<T>(res);
}

export function getResellerToken() {
  if (typeof window === "undefined") {
    return null;
  }
  const token = window.sessionStorage.getItem(RESELLER_TOKEN_KEY);
  if (token) {
    return token;
  }
  const legacyToken =
    window.localStorage.getItem(RESELLER_TOKEN_KEY) ||
    window.localStorage.getItem(LEGACY_RESELLER_TOKEN_KEY);
  if (legacyToken) {
    setResellerToken(legacyToken);
    window.localStorage.removeItem(RESELLER_TOKEN_KEY);
    window.localStorage.removeItem(LEGACY_RESELLER_TOKEN_KEY);
  }
  return legacyToken;
}

export function setResellerToken(token: string) {
  window.sessionStorage.setItem(RESELLER_TOKEN_KEY, token);
  window.localStorage.removeItem(RESELLER_TOKEN_KEY);
  window.localStorage.removeItem(LEGACY_RESELLER_TOKEN_KEY);
}

export function clearResellerToken() {
  window.sessionStorage.removeItem(RESELLER_TOKEN_KEY);
  window.localStorage.removeItem(RESELLER_TOKEN_KEY);
  window.localStorage.removeItem(LEGACY_RESELLER_TOKEN_KEY);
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
