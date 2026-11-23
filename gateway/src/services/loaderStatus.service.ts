import { env, loaderManifestSigningKey } from "../config/env.js";
import type { LoaderStatusRecord, LoaderOperationalStatus } from "../types/loaderStatus.js";
import {
  hmacSha256Base64Url,
  openSealedJson,
  randomToken,
  sealJson
} from "../utils/crypto.js";
import {
  closeRedisClient,
  createHardenedRedisClient,
  type HardenedRedisClient,
  redisHealthCheck,
  runRedisCommand
} from "../utils/redis.js";
import { isSafeDisplayText } from "../utils/displayText.js";

const STATUS_KEY = "rageauth:loader-gateway:loader-status";

const DEFAULT_STATUS: LoaderStatusRecord = {
  status: "online",
  title: "Loader online",
  message: "The loader is accepting sign-ins.",
  revision: "default",
  updatedAt: new Date(0)
};

export class LoaderStatusService {
  private currentStatus: LoaderStatusRecord = DEFAULT_STATUS;
  private readonly redis: HardenedRedisClient | null;

  constructor() {
    const redisUrl = env.LOADER_STATUS_REDIS_URL ?? env.REDIS_URL;
    this.redis = redisUrl
      ? createHardenedRedisClient({
          url: redisUrl,
          label: "Loader status"
        })
      : null;
  }

  async connect(): Promise<void> {
    if (!this.redis) {
      return;
    }
    if (!this.redis.isOpen) {
      await this.redis.connect();
    }
  }

  async disconnect(): Promise<void> {
    await closeRedisClient(this.redis);
  }

  async healthCheck(): Promise<boolean> {
    try {
      if (!(await redisHealthCheck(this.redis))) {
        return false;
      }
      await this.getStatus();
      return true;
    } catch {
      return false;
    }
  }

  async getStatus(): Promise<LoaderStatusRecord> {
    if (!this.redis) {
      return this.currentStatus;
    }
    const value = await runRedisCommand(
      this.redis,
      "read loader status",
      () => this.redis!.get(STATUS_KEY)
    );
    if (!value) {
      return DEFAULT_STATUS;
    }
    const parsed = parseStoredLoaderStatus(value);
    if (!parsed) {
      throw new Error("Loader status integrity validation failed");
    }
    return parsed;
  }

  async setStatus(input: {
    status: LoaderOperationalStatus;
    title?: string;
    message?: string;
  }): Promise<LoaderStatusRecord> {
    const record = normalizeStatus(input);
    if (this.redis) {
      await runRedisCommand(
        this.redis,
        "write loader status",
        () => this.redis!.set(STATUS_KEY, serializeStatus(record))
      );
    } else {
      this.currentStatus = record;
    }
    return record;
  }
}

export function isLoaderInUpdateMode(status: LoaderStatusRecord): boolean {
  return status.status === "update";
}

export function publicLoaderStatus(status: LoaderStatusRecord) {
  const manifest = publicLoaderManifest(status);
  return {
    status: status.status,
    title: status.title,
    message: status.message,
    revision: status.revision,
    updated_at: status.updatedAt.toISOString(),
    manifest,
    manifest_signature: signLoaderManifest(manifest)
  };
}

export function loaderUpdatePayload(status: LoaderStatusRecord) {
  const publicStatus = publicLoaderStatus(status);
  return {
    success: false,
    error: status.message || "The loader is currently unavailable.",
    code: "loader_update_required",
    ...publicStatus
  };
}

export function publicLoaderManifest(status: LoaderStatusRecord) {
  return {
    schema: "rageauth.loader.manifest.v1",
    status: status.status,
    title: status.title,
    message: status.message,
    revision: status.revision,
    updated_at: status.updatedAt.toISOString()
  };
}

export function signLoaderManifest(manifest: ReturnType<typeof publicLoaderManifest>): string {
  const key = Buffer.from(loaderManifestSigningKey(), "utf8");
  try {
    return `v1,hmac-sha256,${hmacSha256Base64Url(key, canonicalLoaderManifest(manifest))}`;
  } finally {
    key.fill(0);
  }
}

export function canonicalLoaderManifest(manifest: ReturnType<typeof publicLoaderManifest>): string {
  return [
    manifest.schema,
    manifest.status,
    manifest.title,
    manifest.message,
    manifest.revision,
    manifest.updated_at
  ].join("\n");
}

function normalizeStatus(input: {
  status: LoaderOperationalStatus;
  title?: string;
  message?: string;
}): LoaderStatusRecord {
  const title =
    input.title?.trim() ||
    (input.status === "update" ? "Loader update required" : "Loader online");
  const message =
    input.message?.trim() ||
    (input.status === "update"
      ? "The loader is currently being updated. Please try again later."
      : "The loader is accepting sign-ins.");
  if (
    !isSafeDisplayText(title, 1, 120, false) ||
    !isSafeDisplayText(message, 1, 2_000, true)
  ) {
    throw new Error("Loader status display text is invalid");
  }

  return {
    status: input.status,
    title,
    message,
    revision: randomToken(12),
    updatedAt: new Date()
  };
}

function serializeStatus(status: LoaderStatusRecord): string {
  return sealJson("loader-status-v2", {
    ...status,
    updatedAt: status.updatedAt.toISOString()
  });
}

export function parseStoredLoaderStatus(value: string): LoaderStatusRecord | null {
  try {
    const parsed = openSealedJson<unknown>("loader-status-v2", value);
    if (
      !isRecord(parsed) ||
      !hasExactKeys(parsed, [
        "status",
        "title",
        "message",
        "revision",
        "updatedAt"
      ]) ||
      (parsed.status !== "online" && parsed.status !== "update") ||
      !isSafeDisplayText(parsed.title, 1, 120, false) ||
      !isSafeDisplayText(parsed.message, 1, 2_000, true) ||
      typeof parsed.revision !== "string" ||
      !/^(?:default|[A-Za-z0-9_-]{16})$/.test(parsed.revision) ||
      typeof parsed.updatedAt !== "string"
    ) {
      return null;
    }
    const updatedAt = new Date(parsed.updatedAt);
    if (
      Number.isNaN(updatedAt.getTime()) ||
      updatedAt.toISOString() !== parsed.updatedAt
    ) {
      return null;
    }
    return {
      status: parsed.status,
      title: parsed.title,
      message: parsed.message,
      revision: parsed.revision,
      updatedAt
    };
  } catch {
    return null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value)
  );
}

function hasExactKeys(
  value: Record<string, unknown>,
  expected: readonly string[]
): boolean {
  const actual = Object.keys(value).sort();
  const sortedExpected = [...expected].sort();
  return (
    actual.length === sortedExpected.length &&
    actual.every((key, index) => key === sortedExpected[index])
  );
}
