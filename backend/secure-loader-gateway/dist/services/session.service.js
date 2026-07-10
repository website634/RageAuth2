import { env } from "../config/env.js";
import { createClient } from "redis";
import { decryptString, encryptString, hashHwid, hashSecret, randomToken } from "../utils/crypto.js";
export class SessionService {
    sessions = new Map();
    redis;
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
    async connect() {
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
    async disconnect() {
        if (this.redis?.isOpen) {
            await this.redis.quit();
        }
    }
    get storeName() {
        return this.redis ? "redis" : "memory";
    }
    async createSession(input) {
        const rawToken = randomToken(48);
        const tokenHash = hashSecret(rawToken);
        const now = new Date();
        const expiresAt = new Date(now.getTime() + env.SESSION_TTL_SECONDS * 1000);
        const session = {
            tokenHash,
            rageAuthUserId: input.rageAuthUserId,
            hwidHash: hashHwid(input.hardwareId),
            gpuHwidHash: input.gpuHardwareId ? hashHwid(`gpu:${input.gpuHardwareId}`) : undefined,
            encryptedRageAuthSessionToken: encryptString(input.rageAuthSessionToken),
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
        }
        else {
            this.sessions.set(tokenHash, session);
            this.cleanupExpired();
        }
        return { rawToken, session, expiresIn: env.SESSION_TTL_SECONDS };
    }
    async validateSession(input) {
        const tokenHash = hashSecret(input.rawToken);
        const session = await this.readSession(tokenHash);
        if (!session || session.revoked || session.expiresAt <= new Date()) {
            return null;
        }
        if (session.hwidHash !== hashHwid(input.hardwareId)) {
            return null;
        }
        if (session.gpuHwidHash && session.gpuHwidHash !== hashHwid(`gpu:${input.gpuHardwareId ?? ""}`)) {
            return null;
        }
        if (session.loaderVersion !== input.loaderVersion) {
            return null;
        }
        return session;
    }
    async revoke(rawToken) {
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
    getRageAuthSessionToken(session) {
        return decryptString(session.encryptedRageAuthSessionToken);
    }
    cleanupExpired() {
        const now = new Date();
        for (const [tokenHash, session] of this.sessions) {
            if (session.revoked || session.expiresAt <= now) {
                this.sessions.delete(tokenHash);
            }
        }
    }
    async readSession(tokenHash) {
        if (!this.redis) {
            return this.sessions.get(tokenHash) ?? null;
        }
        const value = await this.redis.get(redisKey(tokenHash));
        return value ? parseSession(value) : null;
    }
}
function redisKey(tokenHash) {
    return `rageauth:loader-gateway:session:${tokenHash}`;
}
function serializeSession(session) {
    return JSON.stringify({
        ...session,
        createdAt: session.createdAt.toISOString(),
        expiresAt: session.expiresAt.toISOString()
    });
}
function parseSession(value) {
    try {
        const parsed = JSON.parse(value);
        return {
            ...parsed,
            createdAt: new Date(parsed.createdAt),
            expiresAt: new Date(parsed.expiresAt)
        };
    }
    catch {
        return null;
    }
}
