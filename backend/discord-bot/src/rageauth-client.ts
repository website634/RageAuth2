import { config } from "./config.js";
import { signedHeaders } from "./signing.js";
import { request } from "undici";

export type BotContext = {
  discord_user_id: string;
  guild_id: string;
  discord_username: string;
  interaction_id: string;
};

export type SessionStatus = {
  authenticated: boolean;
  expires_at?: string | null;
  selected_application_id?: string | null;
  selected_application_name?: string | null;
};

export type ApplicationSummary = {
  id: string;
  name: string;
  selected: boolean;
};

export type LicenseUser = {
  id: string;
  username: string;
  active_until: string | null;
  is_lifetime: boolean;
  is_active: boolean;
  online: boolean;
  presence_status: string;
  session_last_seen_at: string | null;
  offline_since: string | null;
  ip_addresses: string[];
  last_ip_seen_at: string | null;
};

export type LicenseInfo = {
  id: string;
  application_id: string;
  code: string;
  duration_minutes: number | null;
  is_credentials_license: boolean;
  is_banned: boolean;
  note: string | null;
  license_type_name: string | null;
  activated: boolean;
  hardware_ids: string[];
  gpu_hardware_ids: string[];
  user: LicenseUser | null;
  remaining_seconds: number | null;
};

export type ActiveUser = {
  id: string;
  username: string;
  active_until: string | null;
  online: boolean;
  last_seen_at: string | null;
};

export class RageAuthApiError extends Error {
  constructor(
    public readonly status: number,
    message: string
  ) {
    super(message);
    this.name = "RageAuthApiError";
  }
}

type RageAuthClientSettings = Pick<
  typeof config,
  "backendUrl" | "hostHeader" | "serviceToken" | "signingKey" | "requestTimeoutMs"
>;

export class RageAuthClient {
  constructor(private readonly settings: RageAuthClientSettings = config) {}

  async request<T>(path: string, payload: object): Promise<T> {
    const body = JSON.stringify(payload);
    const target = new URL(`${this.settings.backendUrl}${path}`);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.settings.requestTimeoutMs);
    try {
      const response = await request(target, {
        method: "POST",
        headers: {
          ...signedHeaders({
            serviceToken: this.settings.serviceToken,
            signingKey: this.settings.signingKey,
            method: "POST",
            path: target.pathname,
            body
          }),
          Host: this.settings.hostHeader
        },
        body,
        signal: controller.signal,
        maxRedirections: 0,
        headersTimeout: this.settings.requestTimeoutMs,
        bodyTimeout: this.settings.requestTimeoutMs
      });
      const responseText = await response.body.text();
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw new RageAuthApiError(response.statusCode, parseError(responseText, response.statusCode));
      }
      if (response.statusCode === 204 || responseText.length === 0) {
        return undefined as T;
      }
      return JSON.parse(responseText) as T;
    } catch (error) {
      if (error instanceof RageAuthApiError) throw error;
      if (error instanceof Error && error.name === "AbortError") {
        throw new RageAuthApiError(504, "RageAuth did not respond in time");
      }
      throw new RageAuthApiError(503, "RageAuth is temporarily unavailable");
    } finally {
      clearTimeout(timeout);
    }
  }
}

function parseError(body: string, status: number): string {
  try {
    const parsed = JSON.parse(body) as { detail?: unknown };
    if (typeof parsed.detail === "string") return parsed.detail;
    if (Array.isArray(parsed.detail)) {
      return parsed.detail
        .map(item => {
          if (typeof item !== "object" || item === null) return String(item);
          const value = item as { msg?: unknown };
          return typeof value.msg === "string" ? value.msg : "Invalid request";
        })
        .join("; ");
    }
  } catch {
    // Fall through to the status-only message.
  }
  return `RageAuth request failed (${status})`;
}
