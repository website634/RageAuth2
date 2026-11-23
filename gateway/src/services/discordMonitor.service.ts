import type {
  SecurityEventRecord,
  SecurityEventSeverity,
} from "../types/securityEvent.js";
import { env } from "../config/env.js";
import { hashMonitorValue } from "../utils/crypto.js";
import { RuntimeWebhookResolver } from "./runtimeWebhook.service.js";

const DISCORD_MAX_EMBEDS = 10;
const DISCORD_MAX_FIELD_VALUE = 1024;
const DISCORD_MAX_DESCRIPTION = 4096;
const DISCORD_MAX_RESPONSE_BYTES = 4 * 1024;

type QueuedEvent = {
  event: SecurityEventRecord;
  attempts: number;
};

type MonitorTransport = (
  webhookUrl: string,
  payload: DiscordWebhookPayload,
  timeoutMs: number,
) => Promise<{ ok: boolean; retryAfterMs?: number }>;

export type DiscordWebhookPayload = {
  username: string;
  allowed_mentions: { parse: string[] };
  embeds: Array<{
    title: string;
    description: string;
    color: number;
    fields: Array<{ name: string; value: string; inline: boolean }>;
    footer: { text: string };
    timestamp: string;
  }>;
};

export type DiscordMonitorOptions = {
  webhookUrl: string;
  serviceName: string;
  includeIp: boolean;
  queueLimit: number;
  flushIntervalMs: number;
  timeoutMs: number;
  maxRetries: number;
};

export class DiscordMonitorService {
  private readonly queue: QueuedEvent[] = [];
  private flushTimer: NodeJS.Timeout | undefined;
  private flushing = false;
  private closed = false;
  private dropped = 0;
  private readonly webhookResolver: RuntimeWebhookResolver;

  constructor(
    private readonly options: DiscordMonitorOptions = discordMonitorOptionsFromEnv(),
    private readonly transport: MonitorTransport = sendDiscordWebhook,
    webhookResolver?: RuntimeWebhookResolver,
  ) {
    this.webhookResolver =
      webhookResolver ?? new RuntimeWebhookResolver(options.webhookUrl);
  }

  async connect(): Promise<void> {
    await this.webhookResolver.connect();
  }

  get enabled(): boolean {
    return this.webhookResolver.webhookUrl.length > 0;
  }

  enqueue(event: SecurityEventRecord): void {
    if (!this.enabled || this.closed) {
      return;
    }

    if (this.queue.length >= this.options.queueLimit) {
      this.queue.shift();
      this.dropped += 1;
      if (this.dropped === 1 || this.dropped % 100 === 0) {
        console.warn(
          `Discord monitor queue full; dropped ${this.dropped} oldest event(s)`,
        );
      }
    }

    this.queue.push({ event, attempts: 0 });
    this.scheduleFlush(this.options.flushIntervalMs);
  }

  async flush(): Promise<void> {
    if (this.flushing || this.queue.length === 0) {
      return;
    }

    const webhookUrl = this.webhookResolver.webhookUrl;
    if (!webhookUrl) {
      this.queue.splice(0, this.queue.length);
      return;
    }

    this.clearFlushTimer();
    this.flushing = true;
    const batch = this.queue.splice(0, DISCORD_MAX_EMBEDS);

    try {
      const payload = buildDiscordPayload(
        batch.map((item) => item.event),
        {
          serviceName: this.options.serviceName,
          includeIp: this.options.includeIp,
        },
      );
      const result = await this.transport(
        webhookUrl,
        payload,
        this.options.timeoutMs,
      );
      if (!result.ok) {
        const retryable = batch.filter(
          (item) => item.attempts < this.options.maxRetries,
        );
        for (const item of retryable) {
          item.attempts += 1;
        }
        this.queue.unshift(...retryable);
        const firstRetry = retryable[0];
        if (firstRetry) {
          this.scheduleFlush(
            result.retryAfterMs ?? retryDelayMs(firstRetry.attempts),
          );
        }
      }
    } catch (error) {
      const retryable = batch.filter(
        (item) => item.attempts < this.options.maxRetries,
      );
      for (const item of retryable) {
        item.attempts += 1;
      }
      this.queue.unshift(...retryable);
      console.warn(
        "Discord monitor delivery failed",
        error instanceof Error
          ? sanitizeText(error.message, 180)
          : "unknown transport error",
      );
      const firstRetry = retryable[0];
      if (firstRetry) {
        this.scheduleFlush(retryDelayMs(firstRetry.attempts));
      }
    } finally {
      this.flushing = false;
      if (this.queue.length > 0 && !this.flushTimer) {
        this.scheduleFlush(this.options.flushIntervalMs);
      }
    }
  }

  async close(): Promise<void> {
    this.closed = true;
    this.clearFlushTimer();
    const deadline = Date.now() + Math.min(this.options.timeoutMs * 2, 10_000);
    while (
      (this.queue.length > 0 || this.flushing) &&
      Date.now() < deadline
    ) {
      if (this.flushing) {
        await new Promise((resolve) => setTimeout(resolve, 25));
      } else {
        await this.flush();
      }
    }
    await this.webhookResolver.close();
  }

  private scheduleFlush(delayMs: number): void {
    if (this.flushTimer || this.closed) {
      return;
    }
    this.flushTimer = setTimeout(
      () => {
        this.flushTimer = undefined;
        void this.flush();
      },
      Math.max(25, delayMs),
    );
    this.flushTimer.unref?.();
  }

  private clearFlushTimer(): void {
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
  }
}

export function buildDiscordPayload(
  events: SecurityEventRecord[],
  options: Pick<DiscordMonitorOptions, "serviceName" | "includeIp">,
): DiscordWebhookPayload {
  return {
    username: "RageAuth Monitor",
    allowed_mentions: { parse: [] },
    embeds: events.slice(0, DISCORD_MAX_EMBEDS).map((event) => ({
      title: sanitizeText(
        `${severityLabel(event.severity)} | ${event.code}`,
        256,
      ),
      description: sanitizeText(event.message, DISCORD_MAX_DESCRIPTION),
      color: severityColor(event.severity),
      fields: buildFields(event, options),
      footer: {
        text: sanitizeText(`${options.serviceName} | ${event.id}`, 2048),
      },
      timestamp: event.createdAt.toISOString(),
    })),
  };
}

function buildFields(
  event: SecurityEventRecord,
  options: Pick<DiscordMonitorOptions, "serviceName" | "includeIp">,
): Array<{ name: string; value: string; inline: boolean }> {
  const fields: Array<{ name: string; value: string; inline: boolean }> = [
    monitorField("Event", event.type, true),
    monitorField("Request", `${event.method} ${event.path}`, true),
    monitorField(
      "IP",
      options.includeIp ? event.ipAddress : fingerprint("ip", event.ipAddress),
      true,
    ),
  ];

  appendField(fields, "Application", event.applicationId, true);
  appendField(fields, "User", event.userId, true);
  appendField(
    fields,
    "License",
    event.monitorLicenseHash ?? event.licenseHash,
    true,
  );
  appendField(
    fields,
    "HWID",
    event.monitorHardwareHash ?? event.hardwareHash,
    true,
  );
  appendField(
    fields,
    "GPU HWID",
    event.monitorGpuHardwareHash ?? event.gpuHardwareHash,
    true,
  );
  appendField(fields, "Session", event.sessionHash, true);
  appendField(fields, "Loader", event.loaderVersion, true);
  appendField(fields, "User agent", event.userAgent, false);
  return fields.slice(0, 25);
}

function appendField(
  fields: Array<{ name: string; value: string; inline: boolean }>,
  name: string,
  value: string | undefined,
  inline: boolean,
): void {
  if (value) {
    fields.push(monitorField(name, value, inline));
  }
}

function monitorField(name: string, value: string, inline: boolean) {
  return {
    name: sanitizeText(name, 256),
    value: sanitizeText(value, DISCORD_MAX_FIELD_VALUE),
    inline,
  };
}

function fingerprint(namespace: string, value: string): string {
  return `${namespace}_${hashMonitorValue(`${namespace}:${value}`).slice(0, 16)}`;
}

function severityColor(severity: SecurityEventSeverity): number {
  if (severity === "critical") return 0xed4245;
  if (severity === "warning") return 0xfee75c;
  return 0x5865f2;
}

function severityLabel(severity: SecurityEventSeverity): string {
  return severity.toUpperCase();
}

function sanitizeText(value: string, maxLength: number): string {
  const sanitized = value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(
      /https:\/\/(?:[^\s/]+\.)?discord(?:app)?\.com\/api\/webhooks\/[^\s]+/gi,
      "[REDACTED_WEBHOOK]",
    )
    .replace(/\bBearer\s+[A-Za-z0-9._~+\/-]+=*/gi, "Bearer [REDACTED]")
    .replace(
      /((?:api[_ -]?key|secret|password|token|signature|proof|cookie)\s*[:=]\s*)\S+/gi,
      "$1[REDACTED]",
    )
    .trim();
  return (sanitized || "n/a").slice(0, maxLength);
}

export async function sendDiscordWebhook(
  webhookUrl: string,
  payload: DiscordWebhookPayload,
  timeoutMs: number,
): Promise<{ ok: boolean; retryAfterMs?: number }> {
  const response = await fetch(webhookUrl, {
    method: "POST",
    headers: {
      accept: "application/json",
      "content-type": "application/json",
      "user-agent": "RageAuth-Monitor/1.0 (+https://rageauth.example.invalid)",
    },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(timeoutMs),
    redirect: "error",
  });
  if (response.ok) {
    await response.body?.cancel().catch(() => undefined);
    return { ok: true };
  }

  if (response.status === 429) {
    const body = await readBoundedDiscordResponse(response);
    const retryAfter = Number(body.retry_after);
    return {
      ok: false,
      retryAfterMs: Number.isFinite(retryAfter)
        ? Math.max(250, Math.min(retryAfter * 1000, 60_000))
        : 1000,
    };
  }

  if (response.status >= 500) {
    await response.body?.cancel().catch(() => undefined);
    return { ok: false };
  }

  await response.body?.cancel().catch(() => undefined);
  console.warn(
    `Discord monitor rejected delivery with HTTP ${response.status}`,
  );
  return { ok: true };
}

async function readBoundedDiscordResponse(
  response: Response
): Promise<{ retry_after?: unknown }> {
  const declaredLength = response.headers.get("content-length");
  if (
    declaredLength &&
    (
      !/^(?:0|[1-9][0-9]{0,6})$/.test(declaredLength) ||
      Number(declaredLength) > DISCORD_MAX_RESPONSE_BYTES
    )
  ) {
    await response.body?.cancel().catch(() => undefined);
    return {};
  }
  if (!response.body) {
    return {};
  }
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > DISCORD_MAX_RESPONSE_BYTES) {
        await reader.cancel().catch(() => undefined);
        return {};
      }
      chunks.push(Buffer.from(value));
    }
    const buffer = Buffer.concat(chunks, total);
    try {
      const parsed = JSON.parse(buffer.toString("utf8")) as unknown;
      return parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? parsed as { retry_after?: unknown }
        : {};
    } catch {
      return {};
    } finally {
      buffer.fill(0);
    }
  } finally {
    reader.releaseLock();
    for (const chunk of chunks) {
      chunk.fill(0);
    }
  }
}

function retryDelayMs(attempt: number): number {
  return Math.min(500 * 2 ** Math.max(0, attempt - 1), 10_000);
}

function discordMonitorOptionsFromEnv(): DiscordMonitorOptions {
  return {
    webhookUrl: env.LOG_MONITOR_DISCORD_WEBHOOK_URL,
    serviceName: env.LOG_MONITOR_SERVICE_NAME,
    includeIp: env.LOG_MONITOR_INCLUDE_IP,
    queueLimit: env.LOG_MONITOR_QUEUE_LIMIT,
    flushIntervalMs: env.LOG_MONITOR_FLUSH_INTERVAL_MS,
    timeoutMs: env.LOG_MONITOR_REQUEST_TIMEOUT_MS,
    maxRetries: env.LOG_MONITOR_MAX_RETRIES,
  };
}
