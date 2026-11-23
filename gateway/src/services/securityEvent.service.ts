import type { Request } from "express";
import { env } from "../config/env.js";
import type {
  SecurityEventPublicRecord,
  SecurityEventRecord,
  SecurityEventSeverity,
  SecurityEventType,
} from "../types/securityEvent.js";
import { getRequestAuditContext } from "../middleware/requestContext.js";
import { getClientIp } from "../utils/errors.js";
import {
  hashHwid,
  hashMonitorValue,
  hashSecret,
  openSealedJson,
  randomToken,
  sealJson,
} from "../utils/crypto.js";
import {
  closeRedisClient,
  createHardenedRedisClient,
  type HardenedRedisClient,
  redisHealthCheck,
  runRedisCommand
} from "../utils/redis.js";
import { DiscordMonitorService } from "./discordMonitor.service.js";
import { RemoteAuditCollectorService } from "./remoteAuditCollector.service.js";
import { SecurityAuditFileService } from "./securityAuditFile.service.js";

const EVENTS_KEY = "rageauth:loader-gateway:security-events";
const MAX_PENDING_RECORDS = 2_000;
const PENDING_OVERFLOW_WARNING_INTERVAL_MS = 30_000;

type RequestEventInput = {
  type: SecurityEventType;
  severity?: SecurityEventSeverity;
  code: string;
  message: string;
  hardwareId?: string;
  gpuHardwareId?: string;
  loaderVersion?: string;
  sessionToken?: string;
  licenseCode?: string;
  applicationId?: string;
  userId?: string;
  statusCode?: number;
  metadata?: Record<string, string | number | boolean | null>;
};

type OperationalEventInput = {
  type: SecurityEventType;
  severity?: SecurityEventSeverity;
  code: string;
  message: string;
  method?: string;
  path?: string;
  statusCode?: number;
  metadata?: Record<string, string | number | boolean | null>;
};

export class SecurityEventService {
  private readonly events: SecurityEventRecord[] = [];
  private readonly pendingRecords = new Set<Promise<void>>();
  private droppedPendingRecords = 0;
  private lastPendingOverflowWarningAt = 0;
  private readonly redis: HardenedRedisClient | null;
  private readonly discordMonitor = new DiscordMonitorService();
  private readonly fileAudit = new SecurityAuditFileService();
  private readonly remoteAudit = new RemoteAuditCollectorService();

  constructor() {
    const redisUrl =
      env.SECURITY_EVENTS_REDIS_URL ??
      env.LOADER_STATUS_REDIS_URL ??
      env.REDIS_URL;
    this.redis = redisUrl
      ? createHardenedRedisClient({
          url: redisUrl,
          label: "Security events",
          onError: (details) => {
            this.recordOperational({
              type: "application_error",
              severity: "critical",
              code: "security_events_redis_error",
              message:
                "The gateway security-event Redis connection reported an error.",
              path: "security-events-redis",
              metadata: {
                error_type: details.name,
                error_code: details.code
              }
            });
          }
        })
      : null;
  }

  async connect(): Promise<void> {
    await this.fileAudit.connect();
    await this.remoteAudit.connect();
    await this.discordMonitor.connect();
    if (!this.redis) {
      return;
    }
    if (!this.redis.isOpen) {
      await this.redis.connect();
    }
  }

  async disconnect(): Promise<void> {
    await Promise.allSettled([...this.pendingRecords]);
    await this.fileAudit.close();
    await this.remoteAudit.close();
    await this.discordMonitor.close();
    await closeRedisClient(this.redis);
  }

  async healthCheck(): Promise<boolean> {
    if (!(await this.fileAudit.healthCheck())) {
      return false;
    }
    if (!(await this.remoteAudit.healthCheck())) {
      return false;
    }
    return redisHealthCheck(this.redis);
  }

  recordFromRequest(
    req: Request,
    input: RequestEventInput,
  ): void {
    const event = this.requestEvent(req, input);
    if (this.pendingRecords.size >= MAX_PENDING_RECORDS) {
      this.droppedPendingRecords += 1;
      this.fileAudit.enqueue(event);
      this.remoteAudit.enqueue(event);
      const now = Date.now();
      if (
        now - this.lastPendingOverflowWarningAt >=
          PENDING_OVERFLOW_WARNING_INTERVAL_MS
      ) {
        this.lastPendingOverflowWarningAt = now;
        console.error(
          "Security event persistence queue is full",
          `dropped=${this.droppedPendingRecords}`
        );
      }
      return;
    }
    const pending = this.record(event);
    this.pendingRecords.add(pending);
    void pending.then(
      () => this.pendingRecords.delete(pending),
      () => this.pendingRecords.delete(pending),
    );
  }

  recordOperationalFromRequest(
    req: Request,
    input: RequestEventInput,
  ): void {
    if (!env.OPERATIONAL_AUDIT_ENABLED) {
      return;
    }
    const event = this.requestEvent(req, input);
    this.fileAudit.enqueue(event);
    this.remoteAudit.enqueue(event);
  }

  recordOperational(input: OperationalEventInput): void {
    if (!env.OPERATIONAL_AUDIT_ENABLED) {
      return;
    }
    const event: SecurityEventRecord = {
      id: randomToken(12),
      type: input.type,
      severity: input.severity ?? severityForCode(input.code),
      code: input.code,
      message: input.message,
      ipAddress: "internal",
      method: input.method ?? "SYSTEM",
      path: input.path ?? "gateway",
      statusCode: input.statusCode,
      applicationId: env.RAGEAUTH_APPLICATION_ID || undefined,
      metadata: input.metadata,
      createdAt: new Date(),
    };
    this.fileAudit.enqueue(event);
    this.remoteAudit.enqueue(event);
  }

  private requestEvent(
    req: Request,
    input: RequestEventInput,
  ): SecurityEventRecord {
    const requestContext = getRequestAuditContext(req);
    return {
      id: randomToken(12),
      type: input.type,
      severity: input.severity ?? severityForCode(input.code),
      code: input.code,
      message: input.message,
      requestId: requestContext.requestId,
      ipAddress: getClientIp(req),
      method: req.method.toUpperCase(),
      path: req.originalUrl.split("?")[0] ?? req.originalUrl,
      statusCode: input.statusCode,
      durationMs: requestContext.durationMs,
      cloudflareRay: safeHeader(req.header("cf-ray"), 128),
      countryCode: safeCountryCode(req.header("cf-ipcountry")),
      userAgent: safeHeader(req.header("user-agent"), 500),
      hardwareHash: input.hardwareId ? hashHwid(input.hardwareId) : undefined,
      gpuHardwareHash: input.gpuHardwareId
        ? hashHwid(`gpu:${input.gpuHardwareId}`)
        : undefined,
      monitorHardwareHash: input.hardwareId
        ? monitorFingerprint("hwid", input.hardwareId)
        : undefined,
      monitorGpuHardwareHash: input.gpuHardwareId
        ? monitorFingerprint("gpu", input.gpuHardwareId)
        : undefined,
      loaderVersion: input.loaderVersion,
      sessionHash: input.sessionToken
        ? shortHash(input.sessionToken)
        : undefined,
      licenseHash: input.licenseCode
        ? shortHash(`license:${input.licenseCode}`)
        : undefined,
      monitorLicenseHash: input.licenseCode
        ? monitorFingerprint("license", input.licenseCode)
        : undefined,
      applicationId:
        input.applicationId || env.RAGEAUTH_APPLICATION_ID || undefined,
      userId: input.userId,
      metadata: input.metadata,
      createdAt: new Date(),
    };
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
    const recent = records.filter(
      (event) => event.createdAt.getTime() >= since,
    );
    const byCode: Record<string, number> = {};
    for (const event of recent) {
      byCode[event.code] = (byCode[event.code] ?? 0) + 1;
    }
    return {
      window_minutes: windowMinutes,
      total: recent.length,
      critical: recent.filter((event) => event.severity === "critical").length,
      warning: recent.filter((event) => event.severity === "warning").length,
      by_code: byCode,
    };
  }

  private async record(event: SecurityEventRecord): Promise<void> {
    this.fileAudit.enqueue(event);
    try {
      if (this.redis) {
        const transaction = this.redis
          .multi()
          .lPush(EVENTS_KEY, serializeSecurityEvent(event))
          .lTrim(EVENTS_KEY, 0, env.SECURITY_EVENTS_RETENTION - 1);
        await runRedisCommand(
          this.redis,
          "record security event",
          () => transaction.exec()
        );
      } else {
        this.events.unshift(event);
        this.events.splice(env.SECURITY_EVENTS_RETENTION);
      }
    } catch (error) {
      console.error(
        "Failed to record gateway security event",
        error instanceof Error ? error.message : error,
      );
    } finally {
      this.remoteAudit.enqueue(event);
      this.discordMonitor.enqueue(event);
    }
  }

  private async readRedisEvents(limit: number): Promise<SecurityEventRecord[]> {
    if (!this.redis) {
      return [];
    }
    const values = await runRedisCommand(
      this.redis,
      "read security events",
      () => this.redis!.lRange(EVENTS_KEY, 0, limit - 1)
    );
    return values
      .map(parseSecurityEvent)
      .filter((event): event is SecurityEventRecord => event !== null);
  }
}

function publicSecurityEvent(
  event: SecurityEventRecord,
): SecurityEventPublicRecord {
  return {
    id: event.id,
    type: event.type,
    severity: event.severity,
    code: event.code,
    message: event.message,
    requestId: event.requestId,
    ipAddress: event.ipAddress,
    method: event.method,
    path: event.path,
    statusCode: event.statusCode,
    durationMs: event.durationMs,
    cloudflareRay: event.cloudflareRay,
    countryCode: event.countryCode,
    userAgent: event.userAgent,
    hardwareHash: event.hardwareHash,
    gpuHardwareHash: event.gpuHardwareHash,
    loaderVersion: event.loaderVersion,
    sessionHash: event.sessionHash,
    licenseHash: event.licenseHash,
    applicationId: event.applicationId,
    userId: event.userId,
    metadata: event.metadata,
    created_at: event.createdAt.toISOString(),
  };
}

function severityForCode(code: string): SecurityEventSeverity {
  if (
    code === "session_nonce_replayed" ||
    code === "session_signature_invalid" ||
    code === "admin_nonce_replayed" ||
    code === "admin_signature_invalid" ||
    code === "trusted_client_required" ||
    code === "trusted_client_invalid" ||
    code === "unhandled_error"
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
    code === "rate_limited" ||
    code === "network_error" ||
    code === "upstream_invalid_response" ||
    code === "rageauth_validation_failed"
  ) {
    return "warning";
  }
  return "info";
}

function safeHeader(
  value: string | undefined,
  maxLength: number,
): string | undefined {
  if (!value) return undefined;
  return (
    value.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, maxLength) ||
    undefined
  );
}

function safeCountryCode(value: string | undefined): string | undefined {
  const normalized = value?.trim().toUpperCase();
  return normalized && /^[A-Z]{2}$/.test(normalized) ? normalized : undefined;
}

function shortHash(value: string): string {
  return hashSecret(value).slice(0, 16);
}

function monitorFingerprint(namespace: string, value: string): string {
  return `${namespace}_${hashMonitorValue(`${namespace}:${value}`).slice(0, 16)}`;
}

function serializeSecurityEvent(event: SecurityEventRecord): string {
  return sealJson("security-event-v2", {
    ...event,
    createdAt: event.createdAt.toISOString(),
  });
}

function parseSecurityEvent(value: string): SecurityEventRecord | null {
  try {
    const parsed = openSealedJson<Omit<
      SecurityEventRecord,
      "createdAt"
    > & { createdAt: string }>("security-event-v2", value);
    if (
      !parsed ||
      typeof parsed.id !== "string" ||
      typeof parsed.type !== "string" ||
      typeof parsed.severity !== "string" ||
      typeof parsed.code !== "string" ||
      typeof parsed.message !== "string" ||
      typeof parsed.ipAddress !== "string" ||
      typeof parsed.createdAt !== "string"
    ) {
      return null;
    }
    const createdAt = new Date(parsed.createdAt);
    if (Number.isNaN(createdAt.getTime())) {
      return null;
    }
    return {
      ...parsed,
      createdAt,
    };
  } catch {
    return null;
  }
}
