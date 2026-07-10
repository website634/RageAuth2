import { z } from "zod";
const envSchema = z.object({
    RAGEAUTH_BASE_URL: z.string().url(),
    RAGEAUTH_API_KEY: z.string().min(1),
    RAGEAUTH_API_SECRET: z.string().min(1),
    RAGEAUTH_ADMIN_KEY: z.string().optional().default(""),
    RAGEAUTH_REQUEST_SIGNING_KEY: z.string().optional().default(""),
    RAGEAUTH_REQUEST_TIMEOUT_MS: z.coerce.number().int().positive().max(30000).default(8000),
    BACKEND_SESSION_SECRET: z.string().min(32),
    SESSION_ENCRYPTION_KEY: z.string().min(32),
    REDIS_URL: z.string().url().optional(),
    ALLOWED_LOADER_VERSIONS: z.string().default("1.0.0"),
    SESSION_TTL_SECONDS: z.coerce.number().int().positive().max(3600).default(300),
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
