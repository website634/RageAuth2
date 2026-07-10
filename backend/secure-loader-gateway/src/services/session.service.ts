import { env } from "../config/env.js";
import { createClient, type RedisClientType } from "redis";
import type { StoredSession } from "../types/session.js";
import { decryptString, encryptString, hashHwid, hashSecret, randomToken } from "../utils/crypto.js";

export type SessionValidationFailure =
  | "session_invalid"
  | "session_expired"
  | "session_revoked"
  | "hwid_mismatch"
  | "gpu_hwid_mismatch"
  | "loader_version_mismatch";

export type SessionValidationResult =
  | { session: StoredSession; failure: null }
  | { session: null; failure: SessionValidationFailure };

export class SessionService {
  private readonly sessions = new Map<string, StoredSession>();
  private readonly consumedNonces = new Map<string, Date>();
  private readonly redis: RedisClientType | null;

  constructor() {
    this.redis = env.REDIS_URL
      ? createClient({
          url: env.REDIS_URL,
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
      console.error("Gateway Redis error", error instanceof Error ? error.message : error);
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

  get storeName(): "redis" | "memory" {
    return this.redis ? "redis" : "memory";
  }

  async createSession(input: {
    rageAuthUserId: string;
    hardwareId: string;
    gpuHardwareId: string;
    rageAuthSessionToken: string;
    loaderVersion: string;
    ipAddress: string;
  }): Promise<{ rawToken: string; proofKey: string; session: StoredSession; expiresIn: number }> {
    const rawToken = randomToken(48);
    const proofKey = randomToken(48);
    const tokenHash = hashSecret(rawToken);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + env.SESSION_TTL_SECONDS * 1000);
    const session: StoredSession = {
      tokenHash,
      rageAuthUserId: input.rageAuthUserId,
      hwidHash: hashHwid(input.hardwareId),
      gpuHwidHash: hashHwid(`gpu:${input.gpuHardwareId}`),
      encryptedRageAuthSessionToken: encryptString(input.rageAuthSessionToken),
      encryptedSessionProofKey: encryptString(proofKey),
      loaderVersion: input.loaderVersion,
      ipAddress: input.ipAddress,
      createdAt: now,
      expiresAt,
      revoked: false
    };

    if (this.redis) {
      await this.redis.set(redisKey(tokenHash), serializeSession(session), {
        EX: env.SESSION_TTL_SECONDS
      });
    } else {
      this.sessions.set(tokenHash, session);
      this.cleanupExpired();
    }
    return { rawToken, proofKey, session, expiresIn: env.SESSION_TTL_SECONDS };
  }

  async validateSession(input: {
    rawToken: string;
    hardwareId: string;
    gpuHardwareId: string;
    loaderVersion: string;
  }): Promise<StoredSession | null> {
    const result = await this.validateSessionDetailed(input);
    return result.session;
  }

  async validateSessionDetailed(input: {
    rawToken: string;
    hardwareId: string;
    gpuHardwareId: string;
    loaderVersion: string;
  }): Promise<SessionValidationResult> {
    const tokenValidation = await this.validateSessionTokenDetailed(input.rawToken);
    if (!tokenValidation.session) {
      return tokenValidation;
    }
    return this.validateSessionBindingDetailed(tokenValidation.session, input);
  }

  async validateSessionTokenDetailed(rawToken: string): Promise<SessionValidationResult> {
    const tokenHash = hashSecret(rawToken);
    const session = await this.readSession(tokenHash);
    if (!session) {
      return { session: null, failure: "session_invalid" };
    }
    if (session.revoked) {
      return { session: null, failure: "session_revoked" };
    }
    if (session.expiresAt <= new Date()) {
      return { session: null, failure: "session_expired" };
    }
    return { session, failure: null };
  }

  validateSessionBindingDetailed(
    session: StoredSession,
    input: {
      hardwareId: string;
      gpuHardwareId: string;
      loaderVersion: string;
    }
  ): SessionValidationResult {
    if (session.hwidHash !== hashHwid(input.hardwareId)) {
      return { session: null, failure: "hwid_mismatch" };
    }
    if (!session.gpuHwidHash || session.gpuHwidHash !== hashHwid(`gpu:${input.gpuHardwareId}`)) {
      return { session: null, failure: "gpu_hwid_mismatch" };
    }
    if (session.loaderVersion !== input.loaderVersion) {
      return { session: null, failure: "loader_version_mismatch" };
    }
    return { session, failure: null };
  }

  async revoke(rawToken: string): Promise<void> {
    const tokenHash = hashSecret(rawToken);
    if (this.redis) {
      await this.redis.del(redisKey(tokenHash));
      return;
    }
    const session = this.sessions.get(tokenHash);
    if (session) {
      session.revoked = true;
    }
  }

  getRageAuthSessionToken(session: StoredSession): string {
    return decryptString(session.encryptedRageAuthSessionToken);
  }

  getSessionProofKey(session: StoredSession): string {
    return decryptString(session.encryptedSessionProofKey);
  }

  async consumeNonce(input: { session: StoredSession; nonce: string; ttlSeconds: number }): Promise<boolean> {
    const nonceHash = hashSecret(`${input.session.tokenHash}:${input.nonce}`);
    const key = nonceRedisKey(input.session.tokenHash, nonceHash);

    if (this.redis) {
      const stored = await this.redis.set(key, "1", {
        EX: input.ttlSeconds,
        NX: true
      });
      return stored === "OK";
    }

    this.cleanupExpiredNonces();
    if (this.consumedNonces.has(key)) {
      return false;
    }
    this.consumedNonces.set(key, new Date(Date.now() + input.ttlSeconds * 1000));
    return true;
  }

  async consumeAdminNonce(nonce: string, ttlSeconds: number): Promise<boolean> {
    const nonceHash = hashSecret(`admin:${nonce}`);
    return this.consumeUniqueKey(adminNonceRedisKey(nonceHash), ttlSeconds);
  }

  async beginRotation(session: StoredSession, ttlSeconds: number): Promise<boolean> {
    return this.consumeUniqueKey(rotationRedisKey(session.tokenHash), ttlSeconds);
  }

  async releaseRotation(session: StoredSession): Promise<void> {
    const key = rotationRedisKey(session.tokenHash);
    if (this.redis) {
      await this.redis.del(key);
      return;
    }
    this.consumedNonces.delete(key);
  }

  private async consumeUniqueKey(key: string, ttlSeconds: number): Promise<boolean> {
    if (this.redis) {
      const stored = await this.redis.set(key, "1", {
        EX: ttlSeconds,
        NX: true
      });
      return stored === "OK";
    }

    this.cleanupExpiredNonces();
    if (this.consumedNonces.has(key)) {
      return false;
    }
    this.consumedNonces.set(key, new Date(Date.now() + ttlSeconds * 1000));
    return true;
  }

  private cleanupExpired(): void {
    const now = new Date();
    for (const [tokenHash, session] of this.sessions) {
      if (session.revoked || session.expiresAt <= now) {
        this.sessions.delete(tokenHash);
      }
    }
  }

  private cleanupExpiredNonces(): void {
    const now = new Date();
    for (const [key, expiresAt] of this.consumedNonces) {
      if (expiresAt <= now) {
        this.consumedNonces.delete(key);
      }
    }
  }

  private async readSession(tokenHash: string): Promise<StoredSession | null> {
    if (!this.redis) {
      return this.sessions.get(tokenHash) ?? null;
    }
    const value = await this.redis.get(redisKey(tokenHash));
    return value ? parseSession(value) : null;
  }
}

function redisKey(tokenHash: string): string {
  return `rageauth:loader-gateway:session:${tokenHash}`;
}

function nonceRedisKey(tokenHash: string, nonceHash: string): string {
  return `rageauth:loader-gateway:nonce:${tokenHash}:${nonceHash}`;
}

function adminNonceRedisKey(nonceHash: string): string {
  return `rageauth:loader-gateway:admin-nonce:${nonceHash}`;
}

function rotationRedisKey(tokenHash: string): string {
  return `rageauth:loader-gateway:rotation:${tokenHash}`;
}

function serializeSession(session: StoredSession): string {
  return JSON.stringify({
    ...session,
    createdAt: session.createdAt.toISOString(),
    expiresAt: session.expiresAt.toISOString()
  });
}

function parseSession(value: string): StoredSession | null {
  try {
    const parsed = JSON.parse(value) as Omit<StoredSession, "createdAt" | "expiresAt"> & {
      createdAt: string;
      expiresAt: string;
    };
    return {
      ...parsed,
      createdAt: new Date(parsed.createdAt),
      expiresAt: new Date(parsed.expiresAt)
    };
  } catch {
    return null;
  }
}
