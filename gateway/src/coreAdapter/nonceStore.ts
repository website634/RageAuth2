import { isIP } from "node:net";
import { createClient, type RedisClientType } from "redis";

const REDIS_TIMEOUT_MS = 3_000;

export interface CoreNonceStore {
  readonly durable: boolean;
  connect(): Promise<void>;
  reserve(nonce: string, ttlSeconds: number): Promise<boolean>;
  getSession(key: string): Promise<string | null>;
  createSession(key: string, value: string, ttlSeconds: number): Promise<boolean>;
  rotateSession(input: {
    oldKey: string;
    expectedOldValue: string;
    supersededOldValue: string;
    oldTtlSeconds: number;
    newKey: string;
    newValue: string;
    newTtlSeconds: number;
  }): Promise<"rotated" | "changed" | "collision">;
  refreshSession(
    key: string,
    expectedValue: string,
    ttlSeconds: number
  ): Promise<boolean>;
  replaceSession(
    key: string,
    expectedValue: string,
    replacementValue: string,
    ttlSeconds: number
  ): Promise<boolean>;
  deleteSession(key: string, expectedValue: string): Promise<boolean>;
  healthCheck(): Promise<boolean>;
  close(): Promise<void>;
}

export class RedisCoreNonceStore implements CoreNonceStore {
  readonly durable = true;
  private readonly client: RedisClientType;
  private readonly prefix: string;

  constructor(input: {
    url: string;
    certificateAuthority: Buffer;
    prefix: string;
  }) {
    let connectedOnce = false;
    const endpoint = new URL(input.url);
    this.prefix = input.prefix;
    this.client = createClient({
      url: input.url,
      disableOfflineQueue: true,
      commandsQueueMaxLength: 256,
      socket: {
        connectTimeout: REDIS_TIMEOUT_MS,
        ...(endpoint.protocol === "rediss:"
          ? {
              tls: true,
              servername: isIP(endpoint.hostname)
                ? undefined
                : endpoint.hostname,
              ca: [input.certificateAuthority]
            }
          : {}),
        reconnectStrategy: (attempts) => {
          if (!connectedOnce && attempts >= 5) {
            return new Error("Core-adapter Redis connection failed");
          }
          const base = Math.min(200 * 2 ** Math.min(attempts, 5), 5_000);
          return base + Math.floor(Math.random() * Math.max(1, base / 4));
        }
      }
    }) as RedisClientType;
    this.client.on("ready", () => {
      connectedOnce = true;
    });
    this.client.on("error", () => undefined);
  }

  async connect(): Promise<void> {
    if (!this.client.isOpen) {
      await withTimeout(this.client.connect(), "Redis connect");
    }
    if (!(await this.healthCheck())) {
      throw new Error("Core-adapter Redis is unavailable");
    }
  }

  async reserve(nonce: string, ttlSeconds: number): Promise<boolean> {
    if (!this.client.isReady) {
      throw new Error("Core-adapter Redis is unavailable");
    }
    const result = await withTimeout(
      this.client.set(`${this.prefix}:nonce:${nonce}`, "1", {
        NX: true,
        EX: ttlSeconds
      }),
      "Redis nonce reservation"
    );
    return result === "OK";
  }

  async getSession(key: string): Promise<string | null> {
    assertSessionKey(key);
    return await withTimeout(
      this.client.get(`${this.prefix}:session:${key}`),
      "Redis session read"
    );
  }

  async createSession(
    key: string,
    value: string,
    ttlSeconds: number
  ): Promise<boolean> {
    assertSessionKey(key);
    const result = await withTimeout(
      this.client.set(`${this.prefix}:session:${key}`, value, {
        NX: true,
        EX: ttlSeconds
      }),
      "Redis session creation"
    );
    return result === "OK";
  }

  async rotateSession(input: {
    oldKey: string;
    expectedOldValue: string;
    supersededOldValue: string;
    oldTtlSeconds: number;
    newKey: string;
    newValue: string;
    newTtlSeconds: number;
  }): Promise<"rotated" | "changed" | "collision"> {
    assertSessionKey(input.oldKey);
    assertSessionKey(input.newKey);
    const result = Number(await withTimeout(
      this.client.eval(
        `
        local current = redis.call("GET", KEYS[1])
        if not current or current ~= ARGV[1] then
          return 0
        end
        if redis.call("EXISTS", KEYS[2]) == 1 then
          return -1
        end
        redis.call("SET", KEYS[1], ARGV[2], "EX", ARGV[3])
        redis.call("SET", KEYS[2], ARGV[4], "EX", ARGV[5])
        return 1
      `,
        {
          keys: [
            `${this.prefix}:session:${input.oldKey}`,
            `${this.prefix}:session:${input.newKey}`
          ],
          arguments: [
            input.expectedOldValue,
            input.supersededOldValue,
            input.oldTtlSeconds.toString(),
            input.newValue,
            input.newTtlSeconds.toString()
          ]
        }
      ),
      "Redis session rotation"
    ));
    return result === 1 ? "rotated" : result === -1 ? "collision" : "changed";
  }

  async refreshSession(
    key: string,
    expectedValue: string,
    ttlSeconds: number
  ): Promise<boolean> {
    assertSessionKey(key);
    const result = Number(await withTimeout(
      this.client.eval(
        `
        local current = redis.call("GET", KEYS[1])
        if not current or current ~= ARGV[1] then
          return 0
        end
        redis.call("EXPIRE", KEYS[1], ARGV[2])
        return 1
      `,
        {
          keys: [`${this.prefix}:session:${key}`],
          arguments: [expectedValue, ttlSeconds.toString()]
        }
      ),
      "Redis session refresh"
    ));
    return result === 1;
  }

  async deleteSession(key: string, expectedValue: string): Promise<boolean> {
    assertSessionKey(key);
    const result = Number(await withTimeout(
      this.client.eval(
        `
        local current = redis.call("GET", KEYS[1])
        if not current or current ~= ARGV[1] then
          return 0
        end
        return redis.call("DEL", KEYS[1])
      `,
        {
          keys: [`${this.prefix}:session:${key}`],
          arguments: [expectedValue]
        }
      ),
      "Redis session deletion"
    ));
    return result === 1;
  }

  async replaceSession(
    key: string,
    expectedValue: string,
    replacementValue: string,
    ttlSeconds: number
  ): Promise<boolean> {
    assertSessionKey(key);
    const result = Number(await withTimeout(
      this.client.eval(
        `
        local current = redis.call("GET", KEYS[1])
        if not current or current ~= ARGV[1] then
          return 0
        end
        redis.call("SET", KEYS[1], ARGV[2], "EX", ARGV[3])
        return 1
      `,
        {
          keys: [`${this.prefix}:session:${key}`],
          arguments: [
            expectedValue,
            replacementValue,
            ttlSeconds.toString()
          ]
        }
      ),
      "Redis session replacement"
    ));
    return result === 1;
  }

  async healthCheck(): Promise<boolean> {
    if (!this.client.isReady) {
      return false;
    }
    try {
      return (await withTimeout(this.client.ping(), "Redis health check")) === "PONG";
    } catch {
      return false;
    }
  }

  async close(): Promise<void> {
    if (!this.client.isOpen) {
      return;
    }
    try {
      await withTimeout(this.client.quit(), "Redis close", 2_000);
    } catch {
      if (this.client.isOpen) {
        await this.client.disconnect().catch(() => undefined);
      }
    }
  }
}

export class MemoryCoreNonceStore implements CoreNonceStore {
  readonly durable = false;
  private readonly entries = new Map<string, number>();
  private readonly sessions = new Map<
    string,
    { value: string; expiresAt: number }
  >();

  async connect(): Promise<void> {
    return Promise.resolve();
  }

  async reserve(nonce: string, ttlSeconds: number): Promise<boolean> {
    const now = Date.now();
    for (const [key, expiresAt] of this.entries) {
      if (expiresAt <= now) {
        this.entries.delete(key);
      }
    }
    if (this.entries.has(nonce)) {
      return false;
    }
    this.entries.set(nonce, now + ttlSeconds * 1_000);
    return true;
  }

  async getSession(key: string): Promise<string | null> {
    this.cleanupSessions();
    return this.sessions.get(key)?.value ?? null;
  }

  async createSession(
    key: string,
    value: string,
    ttlSeconds: number
  ): Promise<boolean> {
    this.cleanupSessions();
    if (this.sessions.has(key)) {
      return false;
    }
    this.sessions.set(key, {
      value,
      expiresAt: Date.now() + ttlSeconds * 1_000
    });
    return true;
  }

  async rotateSession(input: {
    oldKey: string;
    expectedOldValue: string;
    supersededOldValue: string;
    oldTtlSeconds: number;
    newKey: string;
    newValue: string;
    newTtlSeconds: number;
  }): Promise<"rotated" | "changed" | "collision"> {
    this.cleanupSessions();
    const current = this.sessions.get(input.oldKey);
    if (!current || current.value !== input.expectedOldValue) {
      return "changed";
    }
    if (this.sessions.has(input.newKey)) {
      return "collision";
    }
    this.sessions.set(input.oldKey, {
      value: input.supersededOldValue,
      expiresAt: Date.now() + input.oldTtlSeconds * 1_000
    });
    this.sessions.set(input.newKey, {
      value: input.newValue,
      expiresAt: Date.now() + input.newTtlSeconds * 1_000
    });
    return "rotated";
  }

  async refreshSession(
    key: string,
    expectedValue: string,
    ttlSeconds: number
  ): Promise<boolean> {
    this.cleanupSessions();
    const current = this.sessions.get(key);
    if (!current || current.value !== expectedValue) {
      return false;
    }
    current.expiresAt = Date.now() + ttlSeconds * 1_000;
    return true;
  }

  async deleteSession(key: string, expectedValue: string): Promise<boolean> {
    this.cleanupSessions();
    const current = this.sessions.get(key);
    if (!current || current.value !== expectedValue) {
      return false;
    }
    return this.sessions.delete(key);
  }

  async replaceSession(
    key: string,
    expectedValue: string,
    replacementValue: string,
    ttlSeconds: number
  ): Promise<boolean> {
    this.cleanupSessions();
    const current = this.sessions.get(key);
    if (!current || current.value !== expectedValue) {
      return false;
    }
    this.sessions.set(key, {
      value: replacementValue,
      expiresAt: Date.now() + ttlSeconds * 1_000
    });
    return true;
  }

  async healthCheck(): Promise<boolean> {
    return true;
  }

  async close(): Promise<void> {
    this.entries.clear();
    this.sessions.clear();
  }

  private cleanupSessions(): void {
    const now = Date.now();
    for (const [key, record] of this.sessions) {
      if (record.expiresAt <= now) {
        this.sessions.delete(key);
      }
    }
  }
}

function assertSessionKey(value: string): void {
  if (!/^[a-f0-9]{64}$/.test(value)) {
    throw new Error("Core-adapter session key is invalid");
  }
}

async function withTimeout<T>(
  operation: Promise<T>,
  label: string,
  timeoutMs = REDIS_TIMEOUT_MS
): Promise<T> {
  let timeout: NodeJS.Timeout | null = null;
  try {
    return await Promise.race([
      operation,
      new Promise<never>((_resolve, reject) => {
        timeout = setTimeout(
          () => reject(new Error(`${label} timed out`)),
          timeoutMs
        );
      })
    ]);
  } finally {
    if (timeout) {
      clearTimeout(timeout);
    }
  }
}
