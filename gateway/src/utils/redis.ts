import { createClient } from "redis";
import { isIP } from "node:net";
import { redisCertificateAuthority } from "../config/env.js";

const CONNECT_TIMEOUT_MS = 3_000;
const INITIAL_CONNECT_RETRY_LIMIT = 5;
const MAX_RECONNECT_DELAY_MS = 5_000;
const ERROR_REPORT_INTERVAL_MS = 30_000;
const GRACEFUL_CLOSE_TIMEOUT_MS = 2_000;
const COMMAND_TIMEOUT_MS = 3_000;
const IDEMPOTENT_RETRY_READY_TIMEOUT_MS = 5_000;
const recoveryOperations = new WeakMap<HardenedRedisClient, Promise<void>>();
const closingClients = new WeakSet<HardenedRedisClient>();

export type RedisErrorDetails = {
  name: string;
  code: string;
};

export type HardenedRedisClient = ReturnType<typeof createClient>;

export class RedisCommandTimeoutError extends Error {
  readonly code = "REDIS_COMMAND_TIMEOUT";

  constructor(label: string) {
    super(`${label} Redis command timed out`);
    this.name = "RedisCommandTimeoutError";
  }
}

export function createHardenedRedisClient(input: {
  url: string;
  label: string;
  onError?: (details: RedisErrorDetails) => void;
}): HardenedRedisClient {
  let connectedOnce = false;
  let lastErrorReportAt = 0;
  const endpoint = new URL(input.url);
  const certificateAuthority = redisCertificateAuthority();
  const client = createClient({
    url: input.url,
    disableOfflineQueue: true,
    commandsQueueMaxLength: 1_000,
    socket: {
      connectTimeout: CONNECT_TIMEOUT_MS,
      ...(endpoint.protocol === "rediss:"
        ? {
            tls: true,
            servername: isIP(endpoint.hostname)
              ? undefined
              : endpoint.hostname,
            ca: certificateAuthority
              ? [certificateAuthority]
              : undefined
          }
        : {}),
      reconnectStrategy: (retries) => {
        if (!connectedOnce && retries >= INITIAL_CONNECT_RETRY_LIMIT) {
          return new Error(`${input.label} Redis initial connection failed`);
        }
        const baseDelay = Math.min(
          200 * 2 ** Math.min(retries, 5),
          MAX_RECONNECT_DELAY_MS
        );
        return baseDelay + Math.floor(Math.random() * Math.max(1, baseDelay / 4));
      }
    }
  });

  client.on("ready", () => {
    connectedOnce = true;
  });
  client.on("error", (error) => {
    const now = Date.now();
    if (now - lastErrorReportAt < ERROR_REPORT_INTERVAL_MS) {
      return;
    }
    lastErrorReportAt = now;
    const details = normalizeRedisError(error);
    if (input.onError) {
      input.onError(details);
      return;
    }
    console.error(
      `${input.label} Redis connection error`,
      `${details.name}:${details.code}`
    );
  });
  return client;
}

export async function closeRedisClient(
  client: HardenedRedisClient | null
): Promise<void> {
  if (!client) {
    return;
  }
  closingClients.add(client);
  const recovery = recoveryOperations.get(client);
  if (recovery) {
    let recoveryTimeout: NodeJS.Timeout | null = null;
    try {
      await Promise.race([
        recovery,
        new Promise<void>((resolve) => {
          recoveryTimeout = setTimeout(
            resolve,
            GRACEFUL_CLOSE_TIMEOUT_MS
          );
        })
      ]);
    } finally {
      if (recoveryTimeout) {
        clearTimeout(recoveryTimeout);
      }
    }
  }
  if (!client.isOpen) {
    return;
  }
  let quitCompleted = false;
  const quit = client
    .quit()
    .then(() => {
      quitCompleted = true;
    })
    .catch(() => undefined);
  let quitTimeout: NodeJS.Timeout | null = null;
  try {
    await Promise.race([
      quit,
      new Promise<void>((resolve) => {
        quitTimeout = setTimeout(resolve, GRACEFUL_CLOSE_TIMEOUT_MS);
      })
    ]);
  } finally {
    if (quitTimeout) {
      clearTimeout(quitTimeout);
    }
  }
  if (!quitCompleted && client.isOpen) {
    await client.disconnect().catch(() => undefined);
  }
}

export async function redisHealthCheck(
  client: HardenedRedisClient | null
): Promise<boolean> {
  if (!client) {
    return true;
  }
  try {
    return client.isReady &&
      (
        await runRedisCommand(
          client,
          "health check",
          () => client.ping(),
          1_500
        )
      ) === "PONG";
  } catch {
    return false;
  }
}

export async function runRedisCommand<T>(
  client: HardenedRedisClient,
  label: string,
  operation: () => Promise<T>,
  timeoutMs = COMMAND_TIMEOUT_MS
): Promise<T> {
  let timeout: NodeJS.Timeout | null = null;
  const timeoutError = new RedisCommandTimeoutError(label);
  try {
    return await Promise.race([
      Promise.resolve().then(operation),
      new Promise<never>((_resolve, reject) => {
        timeout = setTimeout(() => reject(timeoutError), timeoutMs);
      })
    ]);
  } catch (error) {
    if (error === timeoutError) {
      triggerRedisRecovery(client);
    }
    throw error;
  } finally {
    if (timeout) {
      clearTimeout(timeout);
    }
  }
}

export async function runIdempotentRedisCommand<T>(
  client: HardenedRedisClient,
  label: string,
  operation: () => Promise<T>,
  timeoutMs = COMMAND_TIMEOUT_MS
): Promise<T> {
  try {
    return await runRedisCommand(
      client,
      label,
      operation,
      timeoutMs
    );
  } catch (firstError) {
    const ready = await waitForRedisReady(
      client,
      IDEMPOTENT_RETRY_READY_TIMEOUT_MS
    );
    if (!ready) {
      throw firstError;
    }
    return runRedisCommand(
      client,
      `${label} retry`,
      operation,
      timeoutMs
    );
  }
}

export async function scanRedisKeys(
  client: HardenedRedisClient,
  input: {
    label: string;
    pattern: string;
    maxKeys: number;
    count?: number;
  }
): Promise<string[]> {
  if (
    !input.pattern ||
    input.pattern.length > 512 ||
    !Number.isSafeInteger(input.maxKeys) ||
    input.maxKeys < 1 ||
    input.maxKeys > 10_000 ||
    (
      input.count !== undefined &&
      (
        !Number.isSafeInteger(input.count) ||
        input.count < 10 ||
        input.count > 1_000
      )
    )
  ) {
    throw new Error("Redis scan bounds are invalid");
  }

  const keys: string[] = [];
  let cursor = 0;
  do {
    const result = await runRedisCommand(
      client,
      input.label,
      () => client.scan(cursor, {
        MATCH: input.pattern,
        COUNT: input.count ?? 100
      })
    );
    cursor = Number(result.cursor);
    if (!Number.isSafeInteger(cursor) || cursor < 0) {
      throw new Error("Redis returned an invalid scan cursor");
    }
    for (const key of result.keys) {
      if (typeof key !== "string") {
        throw new Error("Redis returned an invalid scan key");
      }
      keys.push(key);
      if (keys.length >= input.maxKeys) {
        return keys;
      }
    }
  } while (cursor !== 0);
  return keys;
}

function triggerRedisRecovery(client: HardenedRedisClient): void {
  if (recoveryOperations.has(client) || closingClients.has(client)) {
    return;
  }
  const recovery = (async () => {
    if (client.isOpen) {
      await client.disconnect().catch(() => undefined);
    }
    if (!client.isOpen && !closingClients.has(client)) {
      await client.connect();
    }
    if (closingClients.has(client) && client.isOpen) {
      await client.disconnect().catch(() => undefined);
    }
  })()
    .catch(() => undefined)
    .finally(() => {
      recoveryOperations.delete(client);
    });
  recoveryOperations.set(client, recovery);
}

async function waitForRedisReady(
  client: HardenedRedisClient,
  timeoutMs: number
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (client.isReady) {
      return true;
    }
    const recovery = recoveryOperations.get(client);
    if (recovery) {
      await Promise.race([
        recovery,
        delay(Math.min(100, Math.max(1, deadline - Date.now())))
      ]).catch(() => undefined);
    } else {
      await delay(Math.min(50, Math.max(1, deadline - Date.now())));
    }
  }
  return client.isReady;
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function normalizeRedisError(error: unknown): RedisErrorDetails {
  if (!(error instanceof Error)) {
    return { name: "Error", code: "unknown" };
  }
  const code = (error as NodeJS.ErrnoException).code;
  return {
    name: error.name.slice(0, 80) || "Error",
    code:
      typeof code === "string" && /^[A-Z0-9_-]{1,40}$/i.test(code)
        ? code
        : "unknown"
  };
}
