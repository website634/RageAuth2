import { env } from "../config/env.js";
import { createClient } from "redis";
import { decryptString, encryptString, hashHwid, hashSecret, randomToken } from "../utils/crypto.js";
export class SessionService {
    sessions = new Map();
    consumedNonces = new Map();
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
        const proofKey = randomToken(48);
        const tokenHash = hashSecret(rawToken);
        const now = new Date();
        const expiresAt = new Date(now.getTime() + env.SESSION_TTL_SECONDS * 1000);
        const session = {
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
        }
        else {
            this.sessions.set(tokenHash, session);
            this.cleanupExpired();
        }
        return { rawToken, proofKey, session, expiresIn: env.SESSION_TTL_SECONDS };
    }
    async validateSession(input) {
        const result = await this.validateSessionDetailed(input);
        return result.session;
    }
    async validateSessionDetailed(input) {
        const tokenValidation = await this.validateSessionTokenDetailed(input.rawToken);
        if (!tokenValidation.session) {
            return tokenValidation;
        }
        return this.validateSessionBindingDetailed(tokenValidation.session, input);
    }
    async validateSessionTokenDetailed(rawToken) {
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
    validateSessionBindingDetailed(session, input) {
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
    getSessionProofKey(session) {
        return decryptString(session.encryptedSessionProofKey);
    }
    async consumeNonce(input) {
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
    async consumeAdminNonce(nonce, ttlSeconds) {
        const nonceHash = hashSecret(`admin:${nonce}`);
        return this.consumeUniqueKey(adminNonceRedisKey(nonceHash), ttlSeconds);
    }
    async beginRotation(session, ttlSeconds) {
        return this.consumeUniqueKey(rotationRedisKey(session.tokenHash), ttlSeconds);
    }
    async releaseRotation(session) {
        const key = rotationRedisKey(session.tokenHash);
        if (this.redis) {
            await this.redis.del(key);
            return;
        }
        this.consumedNonces.delete(key);
    }
    async consumeUniqueKey(key, ttlSeconds) {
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
    cleanupExpired() {
        const now = new Date();
        for (const [tokenHash, session] of this.sessions) {
            if (session.revoked || session.expiresAt <= now) {
                this.sessions.delete(tokenHash);
            }
        }
    }
    cleanupExpiredNonces() {
        const now = new Date();
        for (const [key, expiresAt] of this.consumedNonces) {
            if (expiresAt <= now) {
                this.consumedNonces.delete(key);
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
function nonceRedisKey(tokenHash, nonceHash) {
    return `rageauth:loader-gateway:nonce:${tokenHash}:${nonceHash}`;
}
function adminNonceRedisKey(nonceHash) {
    return `rageauth:loader-gateway:admin-nonce:${nonceHash}`;
}
function rotationRedisKey(tokenHash) {
    return `rageauth:loader-gateway:rotation:${tokenHash}`;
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
