import crypto from "node:crypto";
import { env, validateDiscordWebhookUrl } from "../config/env.js";
import {
  closeRedisClient,
  createHardenedRedisClient,
  type HardenedRedisClient,
  runRedisCommand
} from "../utils/redis.js";

const RUNTIME_WEBHOOK_KEY = "rageauth:monitoring:discord-webhook:v2";
const ENCRYPTED_SECRET_PREFIX = "enc:v2:";
const RUNTIME_WEBHOOK_AAD = Buffer.from(
  "rageauth-runtime-webhook-config/v2",
  "utf8",
);
const MAX_RUNTIME_WEBHOOK_CIPHERTEXT_LENGTH = 4 * 1024;
const MAX_RUNTIME_WEBHOOK_RECORD_LENGTH = 8 * 1024;

type RuntimeWebhookPayload = {
  version: 2;
  enabled: boolean;
  webhook_url: string | null;
};

export function encryptRuntimeWebhookRecord(
  input: { enabled: boolean; webhookUrl?: string | null },
  encryptionKeyB64: string,
): string {
  const webhookUrl = input.webhookUrl ?? null;
  if (input.enabled) {
    if (typeof webhookUrl !== "string") {
      throw new Error("Enabled runtime webhook configuration requires a URL");
    }
    validateDiscordWebhookUrl(webhookUrl);
  } else if (webhookUrl !== null) {
    throw new Error("Disabled runtime webhook configuration must not contain a URL");
  }

  const key = decodeEncryptionKey(encryptionKeyB64);
  const iv = crypto.randomBytes(12);
  const plaintext = Buffer.from(JSON.stringify({
    version: 2,
    enabled: input.enabled,
    webhook_url: webhookUrl,
  } satisfies RuntimeWebhookPayload), "utf8");
  let encrypted: Buffer | null = null;
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(RUNTIME_WEBHOOK_AAD);
    encrypted = Buffer.concat([
      iv,
      cipher.update(plaintext),
      cipher.final(),
      cipher.getAuthTag(),
    ]);
    return JSON.stringify({
      version: 2,
      ciphertext:
        `${ENCRYPTED_SECRET_PREFIX}${encrypted.toString("base64")}`,
    });
  } finally {
    encrypted?.fill(0);
    plaintext.fill(0);
    iv.fill(0);
    key.fill(0);
  }
}

export function decryptRuntimeWebhookCiphertext(
  ciphertext: string,
  encryptionKeyB64: string,
): string {
  if (!ciphertext.startsWith(ENCRYPTED_SECRET_PREFIX)) {
    throw new Error("Runtime webhook ciphertext has an invalid format");
  }
  const encoded = ciphertext.slice(ENCRYPTED_SECRET_PREFIX.length);
  if (
    ciphertext.length > MAX_RUNTIME_WEBHOOK_CIPHERTEXT_LENGTH ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      encoded
    )
  ) {
    throw new Error("Runtime webhook ciphertext has an invalid format");
  }
  const key = decodeEncryptionKey(encryptionKeyB64);
  const encrypted = Buffer.from(encoded, "base64");
  if (
    encrypted.length < 12 + 16 ||
    encrypted.toString("base64") !== encoded
  ) {
    key.fill(0);
    encrypted.fill(0);
    throw new Error("Runtime webhook ciphertext is truncated");
  }
  const iv = encrypted.subarray(0, 12);
  const authTag = encrypted.subarray(encrypted.length - 16);
  const body = encrypted.subarray(12, encrypted.length - 16);
  let plaintext: Buffer | null = null;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(RUNTIME_WEBHOOK_AAD);
    decipher.setAuthTag(authTag);
    plaintext = Buffer.concat([decipher.update(body), decipher.final()]);
    return plaintext.toString("utf8");
  } finally {
    plaintext?.fill(0);
    encrypted.fill(0);
    key.fill(0);
  }
}

export function resolveRuntimeWebhookRecord(
  serialized: string | null,
  encryptionKeyB64: string,
  fallbackUrl: string,
): string {
  if (serialized === null) {
    return fallbackUrl;
  }
  if (serialized.length > MAX_RUNTIME_WEBHOOK_RECORD_LENGTH) {
    throw new Error("Runtime webhook record is too large");
  }
  const record = JSON.parse(serialized) as {
    version?: unknown;
    ciphertext?: unknown;
  };
  if (
    !record ||
    typeof record !== "object" ||
    Array.isArray(record) ||
    Object.keys(record).sort().join(",") !== "ciphertext,version" ||
    record.version !== 2 ||
    typeof record.ciphertext !== "string"
  ) {
    throw new Error("Runtime webhook record is invalid");
  }
  const plaintext = decryptRuntimeWebhookCiphertext(
    record.ciphertext,
    encryptionKeyB64,
  );
  const payload = JSON.parse(plaintext) as Partial<RuntimeWebhookPayload>;
  if (
    !payload ||
    typeof payload !== "object" ||
    Array.isArray(payload) ||
    Object.keys(payload).sort().join(",") !==
      "enabled,version,webhook_url" ||
    payload.version !== 2 ||
    typeof payload.enabled !== "boolean"
  ) {
    throw new Error("Runtime webhook payload is invalid");
  }
  if (!payload.enabled) {
    if (payload.webhook_url !== null) {
      throw new Error("Runtime webhook payload is invalid");
    }
    return "";
  }
  if (typeof payload.webhook_url !== "string") {
    throw new Error("Runtime webhook payload is missing a URL");
  }
  validateDiscordWebhookUrl(payload.webhook_url);
  return payload.webhook_url;
}

function decodeEncryptionKey(encryptionKeyB64: string): Buffer {
  const key = Buffer.from(encryptionKeyB64, "base64");
  if (
    key.length !== 32 ||
    key.toString("base64") !== encryptionKeyB64
  ) {
    key.fill(0);
    throw new Error(
      "Runtime webhook encryption key must be canonical base64 for 32 bytes",
    );
  }
  return key;
}

export class RuntimeWebhookResolver {
  private redis: HardenedRedisClient | null = null;
  private refreshTimer: NodeJS.Timeout | undefined;
  private refreshPromise: Promise<void> | null = null;
  private currentWebhookUrl: string;
  private lastWarningAt = 0;
  private closing = false;

  constructor(
    private readonly fallbackUrl = env.LOG_MONITOR_DISCORD_WEBHOOK_URL,
    private readonly redisUrl = env.LOG_MONITOR_CONFIG_REDIS_URL,
    private readonly encryptionKeyB64 = env.LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64,
    private readonly refreshMs = env.LOG_MONITOR_CONFIG_REFRESH_MS,
  ) {
    this.currentWebhookUrl = fallbackUrl;
  }

  get webhookUrl(): string {
    return this.currentWebhookUrl;
  }

  async connect(): Promise<void> {
    if (!this.redisUrl || !this.encryptionKeyB64 || this.redis) {
      return;
    }
    this.closing = false;
    this.redis = createHardenedRedisClient({
      url: this.redisUrl,
      label: "Runtime webhook",
      onError: () => this.warnRefreshFailure()
    });
    await this.refresh();
    this.refreshTimer = setInterval(() => void this.refresh(), this.refreshMs);
    this.refreshTimer.unref?.();
  }

  async close(): Promise<void> {
    this.closing = true;
    if (this.refreshTimer) {
      clearInterval(this.refreshTimer);
      this.refreshTimer = undefined;
    }
    await this.refreshPromise?.catch(() => undefined);
    await closeRedisClient(this.redis);
    this.redis = null;
    this.refreshPromise = null;
  }

  private async refresh(): Promise<void> {
    if (this.closing || !this.redis) {
      return;
    }
    if (this.refreshPromise) {
      await this.refreshPromise;
      return;
    }
    const redis = this.redis;
    const refreshPromise = this.performRefresh(redis);
    this.refreshPromise = refreshPromise;
    try {
      await refreshPromise;
    } finally {
      if (this.refreshPromise === refreshPromise) {
        this.refreshPromise = null;
      }
    }
  }

  private async performRefresh(redis: HardenedRedisClient): Promise<void> {
    try {
      if (!redis.isOpen) {
        await redis.connect();
      }
      const serialized = await runRedisCommand(
        redis,
        "read runtime webhook",
        () => redis.get(RUNTIME_WEBHOOK_KEY)
      );
      if (!this.closing && this.redis === redis) {
        this.currentWebhookUrl = resolveRuntimeWebhookRecord(
          serialized,
          this.encryptionKeyB64,
          this.fallbackUrl,
        );
      }
    } catch {
      this.warnRefreshFailure();
    }
  }

  private warnRefreshFailure(): void {
    const now = Date.now();
    if (now - this.lastWarningAt < 60_000) {
      return;
    }
    this.lastWarningAt = now;
    console.warn(
      "Runtime Discord monitor configuration refresh failed; retaining the previous safe value",
    );
  }
}
