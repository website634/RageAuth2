import { createClient, type RedisClientType } from "redis";
import type { Request } from "express";
import { env } from "../config/env.js";
import type {
  SecurityEventPublicRecord,
  SecurityEventRecord,
  SecurityEventSeverity,
  SecurityEventType
} from "../types/securityEvent.js";
import { getClientIp } from "../utils/errors.js";
import { hashHwid, hashSecret, randomToken } from "../utils/crypto.js";

const EVENTS_KEY = "rageauth:loader-gateway:security-events";

export class SecurityEventService {
  private readonly events: SecurityEventRecord[] = [];
  private readonly redis: RedisClientType | null;

  constructor() {
    const redisUrl = env.SECURITY_EVENTS_REDIS_URL ?? env.LOADER_STATUS_REDIS_URL ?? env.REDIS_URL;
    this.redis = redisUrl
      ? createClient({
          url: redisUrl,
          socket: {
            reconnectStrategy: (retries) => Math.min(retries * 100, 3000)
          }
        })
      : null;
  }

  async connect(): Promise<void> {
    if (!this.redis) {
      return;
    }
    this.redis.on("error", (error) => {
      console.error("Gateway security events Redis error", error instanceof Error ? error.message : error);
    });
    if (!this.redis.isOpen) {
      await this.redis.connect();
    }
  }

  async disconnect(): Promise<void> {
    if (this.redis?.isOpen) {
      await this.redis.quit();
    }
  }

  recordFromRequest(
    req: Request,
    input: {
      type: SecurityEventType;
      severity?: SecurityEventSeverity;
      code: string;
      message: string;
      hardwareId?: string;
      gpuHardwareId?: string;
      loaderVersion?: string;
      sessionToken?: string;
    }
  ): void {
    void this.record({
      id: randomToken(12),
      type: input.type,
      severity: input.severity ?? severityForCode(input.code),
      code: input.code,
      message: input.message,
      ipAddress: getClientIp(req),
      method: req.method.toUpperCase(),
      path: req.originalUrl.split("?")[0],
      userAgent: req.header("user-agent") || undefined,
      hardwareHash: input.hardwareId ? hashHwid(input.hardwareId) : undefined,
      gpuHardwareHash: input.gpuHardwareId ? hashHwid(`gpu:${input.gpuHardwareId}`) : undefined,
      loaderVersion: input.loaderVersion,
      sessionHash: input.sessionToken ? shortHash(input.sessionToken) : undefined,
      createdAt: new Date()
    });
  }

  async list(limit = 50): Promise<SecurityEventPublicRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const records = this.redis
      ? await this.readRedisEvents(safeLimit)
      : this.events.slice(0, safeLimit);
    return records.map(publicSecurityEvent);
  }

  async summary(minutes = 60): Promise<{
    window_minutes: number;
    total: number;
    critical: number;
    warning: number;
    by_code: Record<string, number>;
  }> {
    const windowMinutes = Math.max(1, Math.min(minutes, 24 * 60));
    const since = Date.now() - windowMinutes * 60_000;
    const records = this.redis
      ? await this.readRedisEvents(env.SECURITY_EVENTS_RETENTION)
      : this.events.slice(0, env.SECURITY_EVENTS_RETENTION);
    const recent = records.filter((event) => event.createdAt.getTime() >= since);
    const byCode: Record<string, number> = {};
    for (const event of recent) {
      byCode[event.code] = (byCode[event.code] ?? 0) + 1;
    }
    return {
      window_minutes: windowMinutes,
      total: recent.length,
      critical: recent.filter((event) => event.severity === "critical").length,
      warning: recent.filter((event) => event.severity === "warning").length,
      by_code: byCode
    };
  }

  private async record(event: SecurityEventRecord): Promise<void> {
    try {
      if (this.redis) {
        await this.redis.lPush(EVENTS_KEY, serializeSecurityEvent(event));
        await this.redis.lTrim(EVENTS_KEY, 0, env.SECURITY_EVENTS_RETENTION - 1);
        return;
      }
      this.events.unshift(event);
      this.events.splice(env.SECURITY_EVENTS_RETENTION);
    } catch (error) {
      console.error("Failed to record gateway security event", error instanceof Error ? error.message : error);
    }
  }

  private async readRedisEvents(limit: number): Promise<SecurityEventRecord[]> {
    if (!this.redis) {
      return [];
    }
    const values = await this.redis.lRange(EVENTS_KEY, 0, limit - 1);
    return values
      .map(parseSecurityEvent)
      .filter((event): event is SecurityEventRecord => event !== null);
  }
}

function publicSecurityEvent(event: SecurityEventRecord): SecurityEventPublicRecord {
  return {
    id: event.id,
    type: event.type,
    severity: event.severity,
    code: event.code,
    message: event.message,
    ipAddress: event.ipAddress,
    method: event.method,
    path: event.path,
    userAgent: event.userAgent,
    hardwareHash: event.hardwareHash,
    gpuHardwareHash: event.gpuHardwareHash,
    loaderVersion: event.loaderVersion,
    sessionHash: event.sessionHash,
    created_at: event.createdAt.toISOString()
  };
}

function severityForCode(code: string): SecurityEventSeverity {
  if (
    code === "session_nonce_replayed" ||
    code === "session_signature_invalid" ||
    code === "admin_nonce_replayed" ||
    code === "admin_signature_invalid" ||
    code === "trusted_client_required" ||
    code === "trusted_client_invalid"
  ) {
    return "critical";
  }
  if (
    code === "hwid_mismatch" ||
    code === "gpu_hwid_mismatch" ||
    code === "session_payload_missing" ||
    code === "session_payload_invalid" ||
    code === "admin_signature_missing" ||
    code === "admin_signature_stale" ||
    code === "rate_limited"
  ) {
    return "warning";
  }
  return "info";
}

function shortHash(value: string): string {
  return hashSecret(value).slice(0, 16);
}

function serializeSecurityEvent(event: SecurityEventRecord): string {
  return JSON.stringify({
    ...event,
    createdAt: event.createdAt.toISOString()
  });
}

function parseSecurityEvent(value: string): SecurityEventRecord | null {
  try {
    const parsed = JSON.parse(value) as Omit<SecurityEventRecord, "createdAt"> & { createdAt: string };
    return {
      ...parsed,
      createdAt: new Date(parsed.createdAt)
    };
  } catch {
    return null;
  }
}
