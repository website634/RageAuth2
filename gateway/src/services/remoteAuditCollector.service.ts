import {
  env,
  internalServiceTlsMaterial
} from "../config/env.js";
import type { SecurityEventRecord } from "../types/securityEvent.js";
import { randomToken } from "../utils/crypto.js";
import { parseStrictUtf8Json } from "../utils/strictJson.js";
import { SecureServiceClient } from "./secureServiceClient.js";
import { serializeAuditEvent } from "./securityAuditFile.service.js";

const RETRY_MIN_MS = 1_000;
const RETRY_MAX_MS = 30_000;

interface PendingBatch {
  requestId: string;
  records: unknown[];
}

export class RemoteAuditCollectorService {
  private readonly client: SecureServiceClient | null;
  private readonly queue: unknown[] = [];
  private drainPromise: Promise<void> | null = null;
  private probePromise: Promise<boolean> | null = null;
  private drainTimer: NodeJS.Timeout | null = null;
  private retryDelayMs = RETRY_MIN_MS;
  private connected = false;
  private healthy = true;
  private droppedRecords = 0;
  private pendingBatch: PendingBatch | null = null;

  constructor() {
    if (!env.REMOTE_AUDIT_URL) {
      this.client = null;
      this.healthy = !env.REMOTE_AUDIT_REQUIRED;
      return;
    }

    const tls = internalServiceTlsMaterial();
    const sharedKey = Buffer.from(
      env.REMOTE_AUDIT_SHARED_KEY_B64,
      "base64"
    );
    const spkiSha256Pins = [
      env.REMOTE_AUDIT_SPKI_SHA256_B64,
      env.REMOTE_AUDIT_BACKUP_SPKI_SHA256_B64
    ]
      .filter(Boolean)
      .map((pin) => Buffer.from(pin, "base64"));
    try {
      this.client = new SecureServiceClient({
        name: "Remote audit collector",
        url: env.REMOTE_AUDIT_URL,
        sharedKey,
        spkiSha256Pins,
        timeoutMs: env.REMOTE_AUDIT_TIMEOUT_MS,
        maxResponseBytes: 32 * 1024,
        clientCertificate: tls.clientCertificate,
        clientPrivateKey: tls.clientPrivateKey,
        certificateAuthority: tls.certificateAuthority,
        requireMutualTls: env.INTERNAL_SERVICE_REQUIRE_MTLS
      });
    } finally {
      sharedKey.fill(0);
      for (const pin of spkiSha256Pins) {
        pin.fill(0);
      }
      tls.clientCertificate?.fill(0);
      tls.clientPrivateKey?.fill(0);
      tls.certificateAuthority?.fill(0);
    }
  }

  async connect(): Promise<void> {
    if (!this.client) {
      if (env.REMOTE_AUDIT_REQUIRED) {
        throw new Error("The required remote audit collector is not configured");
      }
      return;
    }
    const healthy = await this.activeProbe();
    if (!healthy) {
      if (env.REMOTE_AUDIT_REQUIRED) {
        throw new Error("The required remote audit collector is unavailable");
      }
      return;
    }
  }

  enqueue(event: SecurityEventRecord): void {
    if (!this.client) {
      return;
    }
    if (this.queue.length >= env.REMOTE_AUDIT_QUEUE_LIMIT) {
      this.droppedRecords += 1;
      this.healthy = false;
      return;
    }
    const serialized = serializeAuditEvent(event, {
      serviceName: env.LOG_MONITOR_SERVICE_NAME,
      includeIp: env.SECURITY_AUDIT_LOG_INCLUDE_IP
    });
    this.queue.push(
      parseStrictUtf8Json(Buffer.from(serialized.trim(), "utf8"))
    );
    this.scheduleDrain(0);
  }

  async flush(): Promise<void> {
    this.clearTimer();
    while (this.queue.length > 0) {
      await this.drain();
      if (!this.healthy) {
        break;
      }
    }
    if (this.drainPromise) {
      await this.drainPromise;
    }
  }

  async healthCheck(): Promise<boolean> {
    if (!this.client) {
      return !env.REMOTE_AUDIT_REQUIRED;
    }
    if (this.droppedRecords > 0) {
      return false;
    }
    if (this.queue.length > 0) {
      await this.flush();
    }
    if (
      this.droppedRecords > 0 ||
      this.queue.length > 0 ||
      this.pendingBatch
    ) {
      return false;
    }
    const reachable = await this.activeProbe();
    return (
      reachable &&
      this.droppedRecords === 0 &&
      this.healthy &&
      this.connected &&
      this.queue.length === 0 &&
      !this.pendingBatch
    );
  }

  async close(): Promise<void> {
    this.clearTimer();
    await this.flush();
    this.connected = false;
    this.client?.close();
  }

  private async probe(): Promise<boolean> {
    if (!this.client) {
      return false;
    }
    const requestId = randomToken(18);
    try {
      const response = await this.client.postJson({
        version: 1,
        operation: "health",
        request_id: requestId
      });
      return (
        response.statusCode === 200 &&
        isExactHealthResponse(response.body, requestId)
      );
    } catch {
      return false;
    }
  }

  private async activeProbe(): Promise<boolean> {
    if (this.probePromise) {
      return this.probePromise;
    }
    const current = this.probe();
    this.probePromise = current;
    try {
      const reachable = await current;
      this.connected = reachable;
      if (!reachable) {
        this.healthy = false;
      } else if (
        this.droppedRecords === 0 &&
        this.queue.length === 0 &&
        !this.pendingBatch
      ) {
        this.healthy = true;
      }
      return reachable;
    } finally {
      if (this.probePromise === current) {
        this.probePromise = null;
      }
    }
  }

  private scheduleDrain(delayMs: number): void {
    if (
      this.drainTimer ||
      this.drainPromise ||
      !this.client ||
      this.queue.length === 0
    ) {
      return;
    }
    this.drainTimer = setTimeout(() => {
      this.drainTimer = null;
      void this.drain();
    }, delayMs);
    this.drainTimer.unref?.();
  }

  private clearTimer(): void {
    if (this.drainTimer) {
      clearTimeout(this.drainTimer);
      this.drainTimer = null;
    }
  }

  private async drain(): Promise<void> {
    if (this.drainPromise) {
      return this.drainPromise;
    }
    if (!this.client || this.queue.length === 0) {
      return;
    }
    const current = this.sendBatch();
    this.drainPromise = current;
    try {
      await current;
    } finally {
      if (this.drainPromise === current) {
        this.drainPromise = null;
      }
      if (this.queue.length > 0) {
        this.scheduleDrain(this.healthy ? 0 : this.retryDelayMs);
      }
    }
  }

  private async sendBatch(): Promise<void> {
    if (!this.client) {
      return;
    }
    const batch = this.pendingBatch ?? {
      requestId: randomToken(18),
      records: this.queue.slice(0, env.REMOTE_AUDIT_BATCH_SIZE)
    };
    this.pendingBatch = batch;
    try {
      const response = await this.client.postJson({
        version: 1,
        operation: "append_security_events",
        request_id: batch.requestId,
        records: batch.records
      });
      if (
        response.statusCode !== 200 ||
        !isExactAppendResponse(
          response.body,
          batch.requestId,
          batch.records.length
        )
      ) {
        throw new Error("Remote audit collector rejected an append batch");
      }
      this.queue.splice(0, batch.records.length);
      this.pendingBatch = null;
      this.connected = true;
      this.healthy = true;
      this.retryDelayMs = RETRY_MIN_MS;
    } catch {
      this.connected = false;
      this.healthy = false;
      this.retryDelayMs = Math.min(
        this.retryDelayMs * 2,
        RETRY_MAX_MS
      );
    }
  }
}

function isExactHealthResponse(value: unknown, requestId: string): boolean {
  if (!isRecord(value)) {
    return false;
  }
  return (
    Object.keys(value).sort().join(",") === "request_id,status,version" &&
    value.version === 1 &&
    value.request_id === requestId &&
    value.status === "ok"
  );
}

function isExactAppendResponse(
  value: unknown,
  requestId: string,
  count: number
): boolean {
  if (!isRecord(value)) {
    return false;
  }
  return (
    Object.keys(value).sort().join(",") ===
      "accepted_count,cursor,request_id,version" &&
    value.version === 1 &&
    value.request_id === requestId &&
    value.accepted_count === count &&
    typeof value.cursor === "string" &&
    /^[A-Za-z0-9._:-]{1,160}$/.test(value.cursor)
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}
