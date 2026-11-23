import { isIP } from "node:net";
import { createClient, type RedisClientType } from "redis";
import type { TrustServiceConfig } from "./config.js";

const CONNECT_TIMEOUT_MS = 3_000;
const COMMAND_TIMEOUT_MS = 2_000;

export class TrustRedisStore {
  private readonly client: RedisClientType;

  constructor(private readonly config: TrustServiceConfig) {
    const endpoint = new URL(config.redisUrl);
    this.client = createClient({
      url: config.redisUrl,
      disableOfflineQueue: true,
      commandsQueueMaxLength: 500,
      socket: {
        connectTimeout: CONNECT_TIMEOUT_MS,
        tls: endpoint.protocol === "rediss:",
        servername: isIP(endpoint.hostname) ? undefined : endpoint.hostname,
        ca: [config.redisCertificateAuthority],
        reconnectStrategy: (retries) => {
          if (retries >= 5) {
            return new Error("Trust-service Redis reconnect limit reached");
          }
          return Math.min(250 * 2 ** retries, 3_000);
        }
      }
    });
    this.client.on("error", () => undefined);
  }

  async connect(): Promise<void> {
    await withTimeout(this.client.connect(), "Redis connect");
    const pong = await withTimeout(this.client.ping(), "Redis ping");
    if (pong !== "PONG") {
      throw new Error("Trust-service Redis health check failed");
    }
  }

  async claimNonce(input: {
    clientFingerprint: string;
    nonce: string;
    requestDigest: string;
    ttlSeconds: number;
  }): Promise<boolean> {
    const key = `${this.config.redisPrefix}:nonce:${input.clientFingerprint}:${input.nonce}`;
    const result = await withTimeout(
      this.client.set(key, input.requestDigest, {
        NX: true,
        EX: input.ttlSeconds
      }),
      "Redis nonce claim"
    );
    return result === "OK";
  }

  async healthCheck(): Promise<boolean> {
    if (!this.client.isReady) {
      return false;
    }
    try {
      return (await withTimeout(this.client.ping(), "Redis health check")) ===
        "PONG";
    } catch {
      return false;
    }
  }

  async close(): Promise<void> {
    if (!this.client.isOpen) {
      return;
    }
    try {
      await withTimeout(this.client.quit(), "Redis close");
    } catch {
      if (this.client.isOpen) {
        this.client.disconnect();
      }
    }
  }
}

async function withTimeout<T>(promise: Promise<T>, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(
          () => reject(new Error(`${label} timed out`)),
          COMMAND_TIMEOUT_MS
        );
        timer.unref();
      })
    ]);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}
