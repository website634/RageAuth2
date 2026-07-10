import { z } from "zod";
const envSchema = z.object({
    RAGEAUTH_BASE_URL: z.string().url(),
    RAGEAUTH_API_KEY: z.string().min(1),
    RAGEAUTH_API_SECRET: z.string().min(1),
    RAGEAUTH_ADMIN_KEY: z.string().optional().default(""),
    RAGEAUTH_REQUEST_SIGNING_KEY: z.string().optional().default(""),
    RAGEAUTH_HOST_HEADER: z.string().optional().default(""),
    RAGEAUTH_REQUEST_TIMEOUT_MS: z.coerce.number().int().positive().max(30000).default(8000),
    BACKEND_SESSION_SECRET: z.string().min(32),
    SESSION_ENCRYPTION_KEY: z.string().min(32),
    LOADER_GATEWAY_ADMIN_KEY: z.string().optional().default(""),
    REDIS_URL: z.string().url().optional(),
    LOADER_STATUS_REDIS_URL: z.string().url().optional(),
    SECURITY_EVENTS_REDIS_URL: z.string().url().optional(),
    ALLOWED_LOADER_VERSIONS: z.string().default("1.0.0"),
    SESSION_TTL_SECONDS: z.coerce.number().int().positive().max(3600).default(300),
    SESSION_ROTATION_WINDOW_SECONDS: z.coerce.number().int().positive().max(1800).default(60),
    SESSION_PROOF_WINDOW_SECONDS: z.coerce.number().int().positive().max(300).default(120),
    PRESENCE_HEARTBEAT_SECONDS: z.coerce.number().int().min(10).max(60).default(20),
    LOADER_MANIFEST_SIGNING_KEY: z.string().optional().default(""),
    SECURITY_EVENTS_RETENTION: z.coerce.number().int().positive().max(5000).default(500),
    LOGIN_IP_RATE_LIMIT: z.coerce.number().int().positive().max(1000).default(12),
    LOGIN_HWID_RATE_LIMIT: z.coerce.number().int().positive().max(1000).default(5),
    LOADER_STATUS_RATE_LIMIT: z.coerce.number().int().positive().max(5000).default(120),
    SESSION_RATE_LIMIT: z.coerce.number().int().positive().max(5000).default(90),
    ADMIN_RATE_LIMIT: z.coerce.number().int().positive().max(1000).default(60),
    ADMIN_SIGNATURE_WINDOW_SECONDS: z.coerce.number().int().positive().max(300).default(30),
    REQUIRE_SIGNED_ADMIN_REQUESTS: z
        .string()
        .optional()
        .default("true")
        .transform((value) => value.toLowerCase() === "true"),
    TRUSTED_CLIENT_MODE: z.enum(["off", "optional", "required"]).default("off"),
    TRUSTED_CLIENT_FINGERPRINTS: z.string().optional().default(""),
    TRUSTED_CLIENT_FINGERPRINT_HEADER: z.string().optional().default("x-rageauth-client-fingerprint"),
    TRUSTED_CLIENT_VERIFIED_HEADER: z.string().optional().default("x-rageauth-client-verified"),
    REQUIRE_ENCRYPTED_SESSION_PAYLOADS: z
        .string()
        .optional()
        .default("true")
        .transform((value) => value.toLowerCase() === "true"),
    RECHECK_RAGEAUTH_ON_PROTECTED_ACTION: z
        .string()
        .optional()
        .default("true")
        .transform((value) => value.toLowerCase() === "true"),
    PORT: z.coerce.number().int().positive().default(3000)
});
export const env = envSchema.parse(process.env);
if (process.env.NODE_ENV === "production" && !env.REDIS_URL) {
    throw new Error("REDIS_URL is required for the secure loader gateway in production");
}
if (process.env.NODE_ENV === "production" && env.LOADER_GATEWAY_ADMIN_KEY.length < 32) {
    throw new Error("LOADER_GATEWAY_ADMIN_KEY must be at least 32 characters in production");
}
export const allowedLoaderVersions = new Set(env.ALLOWED_LOADER_VERSIONS.split(",")
    .map((version) => version.trim())
    .filter(Boolean));
export function sessionEncryptionKey() {
    const key = Buffer.from(env.SESSION_ENCRYPTION_KEY, "base64");
    if (key.length !== 32) {
        throw new Error("SESSION_ENCRYPTION_KEY must be a base64-encoded 32-byte key");
    }
    return key;
}
export function loaderManifestSigningKey() {
    return env.LOADER_MANIFEST_SIGNING_KEY || env.BACKEND_SESSION_SECRET;
}
export const trustedClientFingerprints = new Set(env.TRUSTED_CLIENT_FINGERPRINTS.split(",")
    .map((fingerprint) => fingerprint.trim().toLowerCase())
    .filter(Boolean));
