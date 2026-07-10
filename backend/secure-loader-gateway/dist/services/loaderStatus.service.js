import { createClient } from "redis";
import { env, loaderManifestSigningKey } from "../config/env.js";
import { hmacSha256Base64Url, randomToken } from "../utils/crypto.js";
const STATUS_KEY = "rageauth:loader-gateway:loader-status";
const DEFAULT_STATUS = {
    status: "online",
    title: "Loader online",
    message: "The loader is accepting sign-ins.",
    revision: "default",
    updatedAt: new Date(0)
};
export class LoaderStatusService {
    currentStatus = DEFAULT_STATUS;
    redis;
    constructor() {
        const redisUrl = env.LOADER_STATUS_REDIS_URL ?? env.REDIS_URL;
        this.redis = redisUrl
            ? createClient({
                url: redisUrl,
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
            console.error("Gateway loader status Redis error", error instanceof Error ? error.message : error);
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
    async getStatus() {
        if (!this.redis) {
            return this.currentStatus;
        }
        const value = await this.redis.get(STATUS_KEY);
        if (!value) {
            return DEFAULT_STATUS;
        }
        return parseStatus(value) ?? DEFAULT_STATUS;
    }
    async setStatus(input) {
        const record = normalizeStatus(input);
        if (this.redis) {
            await this.redis.set(STATUS_KEY, serializeStatus(record));
        }
        else {
            this.currentStatus = record;
        }
        return record;
    }
}
export function isLoaderInUpdateMode(status) {
    return status.status === "update";
}
export function publicLoaderStatus(status) {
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
export function loaderUpdatePayload(status) {
    const publicStatus = publicLoaderStatus(status);
    return {
        success: false,
        error: status.message || "The loader is currently unavailable.",
        code: "loader_update_required",
        ...publicStatus
    };
}
export function publicLoaderManifest(status) {
    return {
        schema: "rageauth.loader.manifest.v1",
        status: status.status,
        title: status.title,
        message: status.message,
        revision: status.revision,
        updated_at: status.updatedAt.toISOString()
    };
}
export function signLoaderManifest(manifest) {
    const key = Buffer.from(loaderManifestSigningKey(), "utf8");
    return `v1,hmac-sha256,${hmacSha256Base64Url(key, canonicalLoaderManifest(manifest))}`;
}
export function canonicalLoaderManifest(manifest) {
    return [
        manifest.schema,
        manifest.status,
        manifest.title,
        manifest.message,
        manifest.revision,
        manifest.updated_at
    ].join("\n");
}
function normalizeStatus(input) {
    const title = input.title?.trim() ||
        (input.status === "update" ? "Loader update required" : "Loader online");
    const message = input.message?.trim() ||
        (input.status === "update"
            ? "The loader is currently being updated. Please try again later."
            : "The loader is accepting sign-ins.");
    return {
        status: input.status,
        title,
        message,
        revision: randomToken(12),
        updatedAt: new Date()
    };
}
function serializeStatus(status) {
    return JSON.stringify({
        ...status,
        updatedAt: status.updatedAt.toISOString()
    });
}
function parseStatus(value) {
    try {
        const parsed = JSON.parse(value);
        if (parsed.status !== "online" && parsed.status !== "update") {
            return null;
        }
        return {
            status: parsed.status,
            title: typeof parsed.title === "string" ? parsed.title : DEFAULT_STATUS.title,
            message: typeof parsed.message === "string" ? parsed.message : DEFAULT_STATUS.message,
            revision: typeof parsed.revision === "string" ? parsed.revision : "unknown",
            updatedAt: new Date(parsed.updatedAt)
        };
    }
    catch {
        return null;
    }
}
