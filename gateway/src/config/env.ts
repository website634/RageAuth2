import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync
} from "node:fs";
import { isIP } from "node:net";
import { isAbsolute } from "node:path";
import { z } from "zod";

const minimumV2ChallengeTtl = process.env.NODE_ENV === "test" ? 1 : 10;
const FILE_BACKED_SECRET_NAMES = [
  "RAGEAUTH_API_KEY",
  "RAGEAUTH_API_SECRET",
  "RAGEAUTH_REQUEST_SIGNING_KEY",
  "RAGEAUTH_RESPONSE_SIGNING_KEY",
  "BACKEND_SESSION_SECRET",
  "SESSION_ENCRYPTION_KEY",
  "LOADER_GATEWAY_ADMIN_KEY",
  "LOADER_GATEWAY_ADMIN_SIGNING_KEY",
  "REDIS_URL",
  "LOADER_STATUS_REDIS_URL",
  "SECURITY_EVENTS_REDIS_URL",
  "REDIS_CA_B64",
  "LOG_MONITOR_CONFIG_REDIS_URL",
  "LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64",
  "LOADER_MANIFEST_SIGNING_KEY",
  "LOG_MONITOR_DISCORD_WEBHOOK_URL",
  "LOG_MONITOR_HASH_KEY",
  "TRUSTED_CLIENT_PROXY_SECRET",
  "INTERNAL_SERVICE_CLIENT_CERT_B64",
  "INTERNAL_SERVICE_CLIENT_KEY_B64",
  "INTERNAL_SERVICE_CA_B64",
  "V2_SIGNING_PRIVATE_KEY_B64",
  "V2_SIGNING_SERVICE_SHARED_KEY_B64",
  "V2_ATTESTATION_SHARED_KEY_B64",
  "REMOTE_AUDIT_SHARED_KEY_B64",
  "V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64"
] as const;
const fileBackedSecretNames = new Set<string>();
const normalizedEnvironment = loadFileBackedSecrets(process.env);
const strictBoolean = (defaultValue: "true" | "false") =>
  z
    .enum(["true", "false"])
    .optional()
    .default(defaultValue)
    .transform((value) => value === "true");

const envSchema = z.object({
  DEPLOYMENT_SECURITY_PROFILE: z
    .enum(["external-trust", "single-host-hardened"])
    .optional()
    .default("external-trust"),
  REQUIRE_FILE_BACKED_SECRETS: strictBoolean("false"),
  RAGEAUTH_BASE_URL: z.string().url(),
  RAGEAUTH_HEALTH_URL: z.string().optional().default(""),
  RAGEAUTH_BACKUP_BASE_URL: z.string().optional().default(""),
  RAGEAUTH_BACKUP_HEALTH_URL: z.string().optional().default(""),
  RAGEAUTH_API_KEY: z.string().min(1),
  RAGEAUTH_API_SECRET: z.string().min(1),
  RAGEAUTH_APPLICATION_ID: z
    .union([z.string().uuid(), z.literal("")])
    .optional()
    .default(""),
  RAGEAUTH_REQUEST_SIGNING_KEY: z.string().optional().default(""),
  RAGEAUTH_RESPONSE_SIGNING_KEY: z.string().optional().default(""),
  RAGEAUTH_TLS_SPKI_SHA256_B64: z.string().optional().default(""),
  RAGEAUTH_TLS_BACKUP_SPKI_SHA256_B64: z.string().optional().default(""),
  RAGEAUTH_RESPONSE_SIGNATURE_WINDOW_SECONDS: z.coerce
    .number()
    .int()
    .min(5)
    .max(300)
    .default(30),
  RAGEAUTH_HOST_HEADER: z.string().optional().default(""),
  RAGEAUTH_REQUEST_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .positive()
    .max(30000)
    .default(8000),
  RAGEAUTH_MAX_RESPONSE_BYTES: z.coerce
    .number()
    .int()
    .min(1024)
    .max(1024 * 1024)
    .default(64 * 1024),
  RAGEAUTH_FILE_MAX_RESPONSE_BYTES: z.coerce
    .number()
    .int()
    .min(4096)
    .max(96 * 1024 * 1024)
    .default(24 * 1024 * 1024),
  TRUSTED_PROXY_CIDRS: z
    .string()
    .min(1)
    .max(512)
    .default("loopback"),
  BACKEND_SESSION_SECRET: z.string().min(32),
  SESSION_ENCRYPTION_KEY: z.string().min(32),
  LOADER_GATEWAY_ADMIN_KEY: z.string().optional().default(""),
  LOADER_GATEWAY_ADMIN_SIGNING_KEY: z.string().optional().default(""),
  LOADER_GATEWAY_ADMIN_APPROVAL_PUBLIC_KEY_B64URL: z
    .string()
    .optional()
    .default(""),
  REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS: strictBoolean("false"),
  REDIS_URL: z.string().url().optional(),
  LOADER_STATUS_REDIS_URL: z.string().url().optional(),
  SECURITY_EVENTS_REDIS_URL: z.string().url().optional(),
  REDIS_CA_B64: z.string().optional().default(""),
  LOG_MONITOR_CONFIG_REDIS_URL: z.string().optional().default(""),
  LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64: z.string().optional().default(""),
  LOG_MONITOR_CONFIG_REFRESH_MS: z.coerce
    .number()
    .int()
    .min(1000)
    .max(60000)
    .default(5000),
  ALLOWED_LOADER_VERSIONS: z.string().max(1024).default("1.0.0"),
  SESSION_TTL_SECONDS: z.coerce
    .number()
    .int()
    .positive()
    .max(3600)
    .default(900),
  SESSION_ABSOLUTE_TTL_SECONDS: z.coerce.number().int().min(3600).max(604800).default(86400),
  MAX_CONCURRENT_SESSIONS_PER_USER: z.coerce
    .number()
    .int()
    .min(1)
    .max(50)
    .default(5),
  SESSION_PROOF_WINDOW_SECONDS: z.coerce
    .number()
    .int()
    .positive()
    .max(300)
    .default(120),
  PRESENCE_HEARTBEAT_SECONDS: z.coerce
    .number()
    .int()
    .min(10)
    .max(60)
    .default(20),
  LOADER_MANIFEST_SIGNING_KEY: z.string().optional().default(""),
  SECURITY_EVENTS_RETENTION: z.coerce
    .number()
    .int()
    .positive()
    .max(5000)
    .default(500),
  SECURITY_AUDIT_LOG_PATH: z.string().max(4096).optional().default(""),
  SECURITY_AUDIT_LOG_REQUIRED: strictBoolean("false"),
  SECURITY_AUDIT_LOG_INCLUDE_IP: strictBoolean("false"),
  SECURITY_AUDIT_LOG_QUEUE_LIMIT: z.coerce
    .number()
    .int()
    .min(10)
    .max(10000)
    .default(1000),
  SECURITY_AUDIT_LOG_MAX_BYTES: z.coerce
    .number()
    .int()
    .min(64 * 1024)
    .max(1024 * 1024 * 1024)
    .default(64 * 1024 * 1024),
  SECURITY_AUDIT_LOG_MAX_FILES: z.coerce
    .number()
    .int()
    .min(1)
    .max(30)
    .default(7),
  REMOTE_AUDIT_REQUIRED: strictBoolean("false"),
  REMOTE_AUDIT_URL: z.string().optional().default(""),
  REMOTE_AUDIT_SHARED_KEY_B64: z.string().optional().default(""),
  REMOTE_AUDIT_SPKI_SHA256_B64: z.string().optional().default(""),
  REMOTE_AUDIT_BACKUP_SPKI_SHA256_B64: z
    .string()
    .optional()
    .default(""),
  REMOTE_AUDIT_QUEUE_LIMIT: z.coerce
    .number()
    .int()
    .min(10)
    .max(10_000)
    .default(2_000),
  REMOTE_AUDIT_BATCH_SIZE: z.coerce
    .number()
    .int()
    .min(1)
    .max(100)
    .default(50),
  REMOTE_AUDIT_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .min(500)
    .max(10_000)
    .default(3_000),
  OPERATIONAL_AUDIT_ENABLED: strictBoolean("true"),
  OPERATIONAL_AUDIT_REQUESTS: strictBoolean("true"),
  OPERATIONAL_AUDIT_INCLUDE_HEALTH_CHECKS: strictBoolean("false"),
  LOG_MONITOR_DISCORD_WEBHOOK_URL: z
    .string()
    .max(2048)
    .optional()
    .default(""),
  LOG_MONITOR_HASH_KEY: z.string().optional().default(""),
  LOG_MONITOR_SERVICE_NAME: z
    .string()
    .min(1)
    .max(80)
    .default("rageauth-loader-gateway"),
  LOG_MONITOR_INCLUDE_IP: strictBoolean("false"),
  LOG_MONITOR_QUEUE_LIMIT: z.coerce
    .number()
    .int()
    .min(10)
    .max(10000)
    .default(1000),
  LOG_MONITOR_FLUSH_INTERVAL_MS: z.coerce
    .number()
    .int()
    .min(250)
    .max(30000)
    .default(1000),
  LOG_MONITOR_REQUEST_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .min(1000)
    .max(30000)
    .default(5000),
  LOG_MONITOR_MAX_RETRIES: z.coerce.number().int().min(0).max(5).default(2),
  GLOBAL_IP_RATE_LIMIT: z.coerce
    .number()
    .int()
    .min(100)
    .max(100_000)
    .default(5_000),
  LOGIN_IP_RATE_LIMIT: z.coerce.number().int().positive().max(1000).default(12),
  LOGIN_HWID_RATE_LIMIT: z.coerce
    .number()
    .int()
    .positive()
    .max(1000)
    .default(5),
  LOADER_STATUS_RATE_LIMIT: z.coerce
    .number()
    .int()
    .positive()
    .max(5000)
    .default(120),
  SESSION_RATE_LIMIT: z.coerce.number().int().positive().max(5000).default(90),
  ARTIFACT_RATE_LIMIT: z.coerce
    .number()
    .int()
    .positive()
    .max(5000)
    .default(1200),
  ADMIN_RATE_LIMIT: z.coerce.number().int().positive().max(1000).default(60),
  ADMIN_SIGNATURE_WINDOW_SECONDS: z.coerce
    .number()
    .int()
    .positive()
    .max(300)
    .default(30),
  REQUIRE_SIGNED_ADMIN_REQUESTS: strictBoolean("true"),
  TRUSTED_CLIENT_MODE: z.enum(["off", "optional", "required"]).default("off"),
  TRUSTED_CLIENT_FINGERPRINTS: z.string().max(8192).optional().default(""),
  TRUSTED_CLIENT_FINGERPRINT_HEADER: z
    .string()
    .optional()
    .default("x-rageauth-client-fingerprint"),
  TRUSTED_CLIENT_VERIFIED_HEADER: z
    .string()
    .optional()
    .default("x-rageauth-client-verified"),
  TRUSTED_CLIENT_PROXY_SECRET: z.string().optional().default(""),
  TRUSTED_CLIENT_PROXY_SECRET_HEADER: z
    .string()
    .optional()
    .default("x-rageauth-proxy-attestation"),
  REQUIRE_ENCRYPTED_SESSION_PAYLOADS: strictBoolean("true"),
  RECHECK_RAGEAUTH_ON_PROTECTED_ACTION: strictBoolean("true"),
  INTERNAL_SERVICE_CLIENT_CERT_B64: z.string().optional().default(""),
  INTERNAL_SERVICE_CLIENT_KEY_B64: z.string().optional().default(""),
  INTERNAL_SERVICE_CA_B64: z.string().optional().default(""),
  INTERNAL_SERVICE_REQUIRE_MTLS: strictBoolean("false"),
  V2_ENABLED: strictBoolean("false"),
  V2_LEGACY_IDENTITY_UPGRADE_ENABLED: strictBoolean("false"),
  LEGACY_PROTOCOL_ENABLED: strictBoolean("false"),
  V2_APPLICATION_ID: z.string().optional().default(""),
  V2_SIGNING_KEY_ID: z.string().optional().default(""),
  V2_SIGNING_PROVIDER: z.enum(["local", "remote"]).default("local"),
  V2_SIGNING_PRIVATE_KEY_B64: z.string().optional().default(""),
  V2_SIGNING_PUBLIC_KEY_B64URL: z.string().optional().default(""),
  V2_SIGNING_SERVICE_URL: z.string().optional().default(""),
  V2_SIGNING_SERVICE_SHARED_KEY_B64: z.string().optional().default(""),
  V2_SIGNING_SERVICE_SPKI_SHA256_B64: z.string().optional().default(""),
  V2_SIGNING_SERVICE_BACKUP_SPKI_SHA256_B64: z
    .string()
    .optional()
    .default(""),
  V2_SIGNING_SERVICE_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .min(500)
    .max(10000)
    .default(3000),
  V2_DEVICE_ATTESTATION_MODE: z
    .enum(["off", "optional", "required"])
    .default("off"),
  V2_ATTESTATION_VERIFIER_URL: z.string().optional().default(""),
  V2_ATTESTATION_SHARED_KEY_B64: z.string().optional().default(""),
  V2_ATTESTATION_SPKI_SHA256_B64: z.string().optional().default(""),
  V2_ATTESTATION_BACKUP_SPKI_SHA256_B64: z
    .string()
    .optional()
    .default(""),
  V2_ATTESTATION_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .min(500)
    .max(10000)
    .default(3000),
  V2_ATTESTATION_VERDICT_VERSION: z.coerce
    .number()
    .int()
    .min(1)
    .max(2)
    .default(1),
  V2_ATTESTATION_POLICY_ID: z
    .string()
    .regex(/^[a-z0-9][a-z0-9._-]{2,63}$/)
    .default("rageauth-device-policy-v1"),
  V2_ATTESTATION_MIN_POLICY_REVISION: z.coerce
    .number()
    .int()
    .min(1)
    .max(1_000_000)
    .default(1),
  V2_ATTESTATION_MAX_VERDICT_AGE_SECONDS: z.coerce
    .number()
    .int()
    .min(5)
    .max(300)
    .default(30),
  V2_ATTESTATION_SESSION_MAX_AGE_SECONDS: z.coerce
    .number()
    .int()
    .min(300)
    .max(24 * 60 * 60)
    .default(60 * 60),
  V2_REJECT_SOFTWARE_DEVICE_KEYS: strictBoolean("false"),
  V2_HARDWARE_INVENTORY_MODE: z
    .enum(["off", "optional"])
    .default("off"),
  V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64: z
    .string()
    .optional()
    .default(""),
  V2_HARDWARE_INVENTORY_RETENTION_SECONDS: z.coerce
    .number()
    .int()
    .min(3600)
    .max(90 * 24 * 60 * 60)
    .default(30 * 24 * 60 * 60),
  V2_ARTIFACT_ID: z.string().optional().default(""),
  V2_ARTIFACT_SHA256: z.string().optional().default(""),
  V2_ARTIFACT_PATH: z.string().max(4096).optional().default(""),
  V2_ARTIFACT_MAX_BYTES: z.coerce
    .number()
    .int()
    .min(1024)
    .max(1024 * 1024 * 1024)
    .default(256 * 1024 * 1024),
  V2_ARTIFACT_CHUNK_BYTES: z.coerce
    .number()
    .int()
    .min(1024)
    .max(128 * 1024)
    .default(128 * 1024),
  V2_ARTIFACT_DOWNLOAD_TTL_SECONDS: z.coerce
    .number()
    .int()
    .min(15)
    .max(900)
    .default(600),
  V2_CONTEXT_FILE_MAX_BYTES: z.coerce
    .number()
    .int()
    .min(1024)
    .max(64 * 1024 * 1024)
    .default(16 * 1024 * 1024),
  V2_CONTEXT_FILE_MAX_CONCURRENT: z.coerce
    .number()
    .int()
    .min(1)
    .max(4)
    .default(1),
  V2_ARTIFACT_TICKET_TTL_SECONDS: z.coerce
    .number()
    .int()
    .min(5)
    .max(60)
    .default(20),
  V2_LOGIN_CHALLENGE_TTL_SECONDS: z.coerce
    .number()
    .int()
    .min(minimumV2ChallengeTtl)
    .max(60)
    .default(30),
  V2_SESSION_ROTATION_RECOVERY_TTL_SECONDS: z.coerce
    .number()
    .int()
    .min(30)
    .max(300)
    .default(90),
  V2_LOGIN_CHALLENGE_RATE_LIMIT: z.coerce
    .number()
    .int()
    .positive()
    .max(1000)
    .default(30),
  V2_REQUIRE_FIRMWARE_ANCHOR: strictBoolean("false"),
  PORT: z.coerce.number().int().positive().max(65535).default(3000),
});

export const env = envSchema.parse(normalizedEnvironment);
if (
  env.RAGEAUTH_FILE_MAX_RESPONSE_BYTES <
  Math.ceil(env.V2_CONTEXT_FILE_MAX_BYTES / 3) * 4 + 4096
) {
  throw new Error(
    "RAGEAUTH_FILE_MAX_RESPONSE_BYTES is too small for V2_CONTEXT_FILE_MAX_BYTES"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  !env.REQUIRE_FILE_BACKED_SECRETS
) {
  throw new Error(
    "REQUIRE_FILE_BACKED_SECRETS must remain enabled in production"
  );
}
if (env.REQUIRE_FILE_BACKED_SECRETS) {
  for (const name of FILE_BACKED_SECRET_NAMES) {
    const value = env[name as keyof typeof env];
    if (
      typeof value === "string" &&
      value.length > 0 &&
      !fileBackedSecretNames.has(name)
    ) {
      throw new Error(`${name} must be supplied through ${name}_FILE`);
    }
  }
}
validateCoreUrl(env.RAGEAUTH_BASE_URL);
if (env.RAGEAUTH_HEALTH_URL) {
  validateCoreHealthUrl(env.RAGEAUTH_HEALTH_URL, env.RAGEAUTH_BASE_URL);
}
if (
  Boolean(env.RAGEAUTH_BACKUP_BASE_URL) !==
  Boolean(env.RAGEAUTH_BACKUP_HEALTH_URL)
) {
  throw new Error(
    "RAGEAUTH_BACKUP_BASE_URL and RAGEAUTH_BACKUP_HEALTH_URL must be configured together"
  );
}
if (env.RAGEAUTH_BACKUP_BASE_URL) {
  validateCoreUrl(env.RAGEAUTH_BACKUP_BASE_URL, "RAGEAUTH_BACKUP_BASE_URL");
  validateCoreHealthUrl(
    env.RAGEAUTH_BACKUP_HEALTH_URL,
    env.RAGEAUTH_BACKUP_BASE_URL,
    "RAGEAUTH_BACKUP_HEALTH_URL"
  );
  const primary = new URL(env.RAGEAUTH_BASE_URL);
  const backup = new URL(env.RAGEAUTH_BACKUP_BASE_URL);
  if (
    primary.origin === backup.origin ||
    primary.pathname !== backup.pathname
  ) {
    throw new Error(
      "RAGEAUTH_BACKUP_BASE_URL must use a distinct origin and the same integration path as RAGEAUTH_BASE_URL"
    );
  }
}
if (
  env.RAGEAUTH_TLS_SPKI_SHA256_B64 ||
  env.RAGEAUTH_TLS_BACKUP_SPKI_SHA256_B64 ||
  process.env.NODE_ENV === "production"
) {
  validateServiceSpkiPins(
    "RageAuth core TLS",
    env.RAGEAUTH_TLS_SPKI_SHA256_B64,
    env.RAGEAUTH_TLS_BACKUP_SPKI_SHA256_B64,
    process.env.NODE_ENV === "production"
  );
}
for (const [name, value] of [
  ["REDIS_URL", env.REDIS_URL],
  ["LOADER_STATUS_REDIS_URL", env.LOADER_STATUS_REDIS_URL],
  ["SECURITY_EVENTS_REDIS_URL", env.SECURITY_EVENTS_REDIS_URL],
  ["LOG_MONITOR_CONFIG_REDIS_URL", env.LOG_MONITOR_CONFIG_REDIS_URL || undefined]
] as const) {
  if (value) {
    validateRedisUrl(name, value);
  }
}
if (
  env.REDIS_CA_B64 &&
  !isCanonicalBase64Range(env.REDIS_CA_B64, 32, 256 * 1024)
) {
  throw new Error("REDIS_CA_B64 must be canonical base64-encoded PEM data");
}
if (
  /(?:^|,)\s*(?:\*|true|0\.0\.0\.0\/0|::\/0)\s*(?:,|$)/i.test(
    env.TRUSTED_PROXY_CIDRS
  )
) {
  throw new Error("TRUSTED_PROXY_CIDRS must not trust every source address");
}
validateTrustedProxyCidrs(env.TRUSTED_PROXY_CIDRS);
validateCoreHostHeader(env.RAGEAUTH_HOST_HEADER);
const trustedClientHeaderNames = [
  env.TRUSTED_CLIENT_FINGERPRINT_HEADER,
  env.TRUSTED_CLIENT_VERIFIED_HEADER,
  env.TRUSTED_CLIENT_PROXY_SECRET_HEADER
].map((header) => header.toLowerCase());
if (
  trustedClientHeaderNames.some(
    (header) =>
      !/^[a-z0-9-]{1,64}$/.test(header) ||
      [
        "authorization",
        "connection",
        "content-length",
        "cookie",
        "forwarded",
        "host",
        "transfer-encoding",
        "x-admin-api-key",
        "x-admin-approval-nonce",
        "x-admin-approval-signature",
        "x-admin-approval-timestamp",
        "x-admin-nonce",
        "x-admin-signature",
        "x-admin-timestamp",
        "x-forwarded-for",
        "x-rageauth-client-ip",
        "x-real-ip",
        "x-request-id",
        "x-session-nonce",
        "x-session-signature",
        "x-session-timestamp"
      ].includes(header)
  ) ||
  new Set(trustedClientHeaderNames).size !==
    trustedClientHeaderNames.length
) {
  throw new Error(
    "Trusted-client header names must be valid, distinct, and non-sensitive"
  );
}
if (process.env.NODE_ENV === "production" && !env.REDIS_URL) {
  throw new Error(
    "REDIS_URL is required for the secure loader gateway in production",
  );
}
if (
  process.env.NODE_ENV === "production" &&
  (
    !env.V2_ENABLED ||
    env.LEGACY_PROTOCOL_ENABLED
  )
) {
  throw new Error(
    "Production must enable V2_ENABLED and keep LEGACY_PROTOCOL_ENABLED disabled"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  (
    !z.string().uuid().safeParse(env.RAGEAUTH_APPLICATION_ID).success ||
    env.RAGEAUTH_APPLICATION_ID === "00000000-0000-0000-0000-000000000000"
  )
) {
  throw new Error(
    "RAGEAUTH_APPLICATION_ID must be a non-nil UUID in production"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  (
    env.RAGEAUTH_API_KEY.length < 16 ||
    isObviouslyUnsafeSecret(env.RAGEAUTH_API_KEY)
  )
) {
  throw new Error(
    "RAGEAUTH_API_KEY must be a non-placeholder value of at least 16 characters in production"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  env.LOADER_GATEWAY_ADMIN_KEY.length < 32
) {
  throw new Error(
    "LOADER_GATEWAY_ADMIN_KEY must be at least 32 characters in production",
  );
}
if (
  process.env.NODE_ENV === "production" &&
  !env.REQUIRE_SIGNED_ADMIN_REQUESTS
) {
  throw new Error(
    "REQUIRE_SIGNED_ADMIN_REQUESTS must remain enabled in production"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  (
    env.LOADER_GATEWAY_ADMIN_SIGNING_KEY.length < 32 ||
    env.LOADER_GATEWAY_ADMIN_SIGNING_KEY === env.LOADER_GATEWAY_ADMIN_KEY
  )
) {
  throw new Error(
    "LOADER_GATEWAY_ADMIN_SIGNING_KEY must be a distinct secret of at least 32 characters in production"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  !env.REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS
) {
  throw new Error(
    "REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS must remain enabled in production"
  );
}
if (
  env.REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS &&
  !isCanonicalBase64Url(
    env.LOADER_GATEWAY_ADMIN_APPROVAL_PUBLIC_KEY_B64URL,
    32
  )
) {
  throw new Error(
    "LOADER_GATEWAY_ADMIN_APPROVAL_PUBLIC_KEY_B64URL must be a canonical 32-byte Ed25519 public key when dual control is enabled"
  );
}
if (!isCanonicalBase64(env.SESSION_ENCRYPTION_KEY, 32)) {
  throw new Error(
    "SESSION_ENCRYPTION_KEY must be a base64-encoded 32-byte key"
  );
}
if (
  env.RAGEAUTH_REQUEST_SIGNING_KEY &&
  !isCanonicalBase64(env.RAGEAUTH_REQUEST_SIGNING_KEY, 32)
) {
  throw new Error(
    "RAGEAUTH_REQUEST_SIGNING_KEY must be a base64-encoded 32-byte key"
  );
}
if (
  env.RAGEAUTH_RESPONSE_SIGNING_KEY &&
  !isCanonicalBase64(env.RAGEAUTH_RESPONSE_SIGNING_KEY, 32)
) {
  throw new Error(
    "RAGEAUTH_RESPONSE_SIGNING_KEY must be a base64-encoded 32-byte key"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  !env.RAGEAUTH_REQUEST_SIGNING_KEY
) {
  throw new Error(
    "RAGEAUTH_REQUEST_SIGNING_KEY is required in production"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  !env.RAGEAUTH_RESPONSE_SIGNING_KEY
) {
  throw new Error(
    "RAGEAUTH_RESPONSE_SIGNING_KEY is required in production"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  (
    env.LOADER_MANIFEST_SIGNING_KEY.length < 32 ||
    env.LOADER_MANIFEST_SIGNING_KEY === env.BACKEND_SESSION_SECRET ||
    env.BACKEND_SESSION_SECRET === env.SESSION_ENCRYPTION_KEY
  )
) {
  throw new Error(
    "Session hashing, session encryption, and loader-manifest signing must use distinct production secrets"
  );
}
if (env.LOG_MONITOR_HASH_KEY && env.LOG_MONITOR_HASH_KEY.length < 32) {
  throw new Error(
    "LOG_MONITOR_HASH_KEY must be at least 32 characters when configured",
  );
}
if (
  process.env.NODE_ENV === "production" &&
  env.LOG_MONITOR_HASH_KEY.length < 32
) {
  throw new Error(
    "LOG_MONITOR_HASH_KEY must be at least 32 characters in production"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  env.RAGEAUTH_API_SECRET.length < 32
) {
  throw new Error(
    "RAGEAUTH_API_SECRET must be at least 32 characters in production"
  );
}
if (env.SECURITY_AUDIT_LOG_REQUIRED && !env.SECURITY_AUDIT_LOG_PATH) {
  throw new Error(
    "SECURITY_AUDIT_LOG_PATH is required when SECURITY_AUDIT_LOG_REQUIRED is true",
  );
}
if (
  env.SECURITY_AUDIT_LOG_PATH &&
  !isAbsolute(env.SECURITY_AUDIT_LOG_PATH)
) {
  throw new Error("SECURITY_AUDIT_LOG_PATH must be an absolute path");
}
if (env.LOG_MONITOR_DISCORD_WEBHOOK_URL) {
  validateDiscordWebhookUrl(env.LOG_MONITOR_DISCORD_WEBHOOK_URL);
}
if (
  Boolean(env.LOG_MONITOR_CONFIG_REDIS_URL) !==
  Boolean(env.LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64)
) {
  throw new Error(
    "LOG_MONITOR_CONFIG_REDIS_URL and LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64 must be configured together",
  );
}
if (env.LOG_MONITOR_CONFIG_REDIS_URL) {
  try {
    new URL(env.LOG_MONITOR_CONFIG_REDIS_URL);
  } catch {
    throw new Error("LOG_MONITOR_CONFIG_REDIS_URL must be a valid URL");
  }
}
if (
  env.LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64 &&
  !isCanonicalBase64(env.LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64, 32)
) {
  throw new Error(
    "LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64 must be a canonical base64-encoded 32-byte key",
  );
}
if (
  process.env.NODE_ENV === "production" &&
  (
    !env.SECURITY_AUDIT_LOG_REQUIRED ||
    !env.REMOTE_AUDIT_REQUIRED ||
    !env.OPERATIONAL_AUDIT_ENABLED ||
    !env.OPERATIONAL_AUDIT_REQUESTS
  )
) {
  throw new Error(
    "Production requires durable local and remote security auditing plus operational request auditing"
  );
}
const remoteAuditValues = [
  env.REMOTE_AUDIT_URL,
  env.REMOTE_AUDIT_SHARED_KEY_B64,
  env.REMOTE_AUDIT_SPKI_SHA256_B64
];
if (
  remoteAuditValues.some(Boolean) &&
  !remoteAuditValues.every(Boolean)
) {
  throw new Error(
    "Remote audit URL, authentication key, and primary SPKI pin must be configured together"
  );
}
if (env.REMOTE_AUDIT_REQUIRED && !remoteAuditValues.every(Boolean)) {
  throw new Error(
    "REMOTE_AUDIT_REQUIRED requires a configured remote audit collector"
  );
}
if (env.REMOTE_AUDIT_URL) {
  validateInternalServiceUrl("REMOTE_AUDIT_URL", env.REMOTE_AUDIT_URL);
  if (!isCanonicalBase64(env.REMOTE_AUDIT_SHARED_KEY_B64, 32)) {
    throw new Error(
      "Remote audit authentication key must be canonical base64 for 32 bytes"
    );
  }
  validateServiceSpkiPins(
    "Remote audit collector",
    env.REMOTE_AUDIT_SPKI_SHA256_B64,
    env.REMOTE_AUDIT_BACKUP_SPKI_SHA256_B64,
    process.env.NODE_ENV === "production"
  );
}
const internalServiceTlsValues = [
  env.INTERNAL_SERVICE_CLIENT_CERT_B64,
  env.INTERNAL_SERVICE_CLIENT_KEY_B64
];
if (
  internalServiceTlsValues.some(Boolean) &&
  !internalServiceTlsValues.every(Boolean)
) {
  throw new Error(
    "INTERNAL_SERVICE_CLIENT_CERT_B64 and INTERNAL_SERVICE_CLIENT_KEY_B64 must be configured together"
  );
}
for (const [name, value] of [
  ["INTERNAL_SERVICE_CLIENT_CERT_B64", env.INTERNAL_SERVICE_CLIENT_CERT_B64],
  ["INTERNAL_SERVICE_CLIENT_KEY_B64", env.INTERNAL_SERVICE_CLIENT_KEY_B64],
  ["INTERNAL_SERVICE_CA_B64", env.INTERNAL_SERVICE_CA_B64]
] as const) {
  if (value && !isCanonicalBase64Range(value, 32, 256 * 1024)) {
    throw new Error(`${name} must be canonical base64-encoded PEM data`);
  }
}
if (
  env.INTERNAL_SERVICE_REQUIRE_MTLS &&
  !env.INTERNAL_SERVICE_CLIENT_CERT_B64
) {
  throw new Error(
    "Internal service mutual TLS requires a client certificate and private key"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  (
    !env.INTERNAL_SERVICE_REQUIRE_MTLS ||
    !env.INTERNAL_SERVICE_CLIENT_CERT_B64 ||
    !env.INTERNAL_SERVICE_CLIENT_KEY_B64 ||
    !env.INTERNAL_SERVICE_CA_B64
  )
) {
  throw new Error(
    "Production trust services require mTLS client credentials and an explicit CA bundle"
  );
}
if (env.V2_LEGACY_IDENTITY_UPGRADE_ENABLED && !env.V2_ENABLED) {
  throw new Error(
    "V2_LEGACY_IDENTITY_UPGRADE_ENABLED requires V2_ENABLED"
  );
}
if (env.V2_ENABLED) {
  if (!z.string().uuid().safeParse(env.V2_APPLICATION_ID).success) {
    throw new Error("V2_APPLICATION_ID must be a UUID when V2_ENABLED is true");
  }
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(env.V2_SIGNING_KEY_ID)) {
    throw new Error("V2_SIGNING_KEY_ID has an invalid format");
  }
  if (env.V2_SIGNING_PROVIDER === "local") {
    if (!env.V2_SIGNING_PRIVATE_KEY_B64) {
      throw new Error(
        "V2_SIGNING_PRIVATE_KEY_B64 is required for the local signing provider"
      );
    }
    if (!isCanonicalBase64Range(env.V2_SIGNING_PRIVATE_KEY_B64, 32, 512)) {
      throw new Error(
        "V2_SIGNING_PRIVATE_KEY_B64 must be canonical base64 PKCS#8 data"
      );
    }
  } else {
    if (!isCanonicalBase64Url(env.V2_SIGNING_PUBLIC_KEY_B64URL, 32)) {
      throw new Error(
        "V2_SIGNING_PUBLIC_KEY_B64URL must be a canonical 32-byte base64url key for remote signing"
      );
    }
    validateInternalServiceUrl(
      "V2_SIGNING_SERVICE_URL",
      env.V2_SIGNING_SERVICE_URL
    );
    if (!isCanonicalBase64(env.V2_SIGNING_SERVICE_SHARED_KEY_B64, 32)) {
      throw new Error(
        "Remote v2 signing requires a canonical 32-byte service-authentication key"
      );
    }
    validateServiceSpkiPins(
      "Remote v2 signing",
      env.V2_SIGNING_SERVICE_SPKI_SHA256_B64,
      env.V2_SIGNING_SERVICE_BACKUP_SPKI_SHA256_B64,
      process.env.NODE_ENV === "production"
    );
    if (
      process.env.NODE_ENV === "production" &&
      env.V2_SIGNING_PRIVATE_KEY_B64
    ) {
      throw new Error(
        "V2_SIGNING_PRIVATE_KEY_B64 must not be present when production uses remote signing"
      );
    }
  }
  if (
    process.env.NODE_ENV === "production" &&
    env.V2_SIGNING_PROVIDER !== "remote"
  ) {
    throw new Error(
      "Production v2 signing must use the isolated remote signing provider"
    );
  }
  if (env.V2_DEVICE_ATTESTATION_MODE !== "off") {
    validateInternalServiceUrl(
      "V2_ATTESTATION_VERIFIER_URL",
      env.V2_ATTESTATION_VERIFIER_URL
    );
    if (!isCanonicalBase64(env.V2_ATTESTATION_SHARED_KEY_B64, 32)) {
      throw new Error(
        "Device attestation requires a canonical 32-byte service-authentication key"
      );
    }
    validateServiceSpkiPins(
      "Device attestation",
      env.V2_ATTESTATION_SPKI_SHA256_B64,
      env.V2_ATTESTATION_BACKUP_SPKI_SHA256_B64,
      process.env.NODE_ENV === "production"
    );
  }
  if (process.env.NODE_ENV === "production") {
    if (
      env.DEPLOYMENT_SECURITY_PROFILE === "external-trust" &&
      (
        env.V2_DEVICE_ATTESTATION_MODE !== "required" ||
        !env.V2_REJECT_SOFTWARE_DEVICE_KEYS ||
        env.V2_ATTESTATION_VERDICT_VERSION !== 2
      )
    ) {
      throw new Error(
        "External-trust production requires verified version 2 device attestation verdicts and rejection of software device keys"
      );
    }
    if (
      env.DEPLOYMENT_SECURITY_PROFILE === "single-host-hardened" &&
      (
        env.V2_DEVICE_ATTESTATION_MODE !== "off" ||
        env.V2_REJECT_SOFTWARE_DEVICE_KEYS
      )
    ) {
      throw new Error(
        "Single-host hardened production must disable unverifiable hardware-attestation claims and must not reject clients based on an unverified storage claim"
      );
    }
  }
  if (
    env.V2_HARDWARE_INVENTORY_MODE !== "off" &&
    !isCanonicalBase64(
      env.V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64,
      32
    )
  ) {
    throw new Error(
      "V2 hardware inventory requires a canonical base64-encoded 32-byte encryption key"
    );
  }
  if (
    env.V2_HARDWARE_INVENTORY_MODE === "off" &&
    env.V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64
  ) {
    throw new Error(
      "V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64 must be empty when hardware inventory is disabled"
    );
  }
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(env.V2_ARTIFACT_ID)) {
    throw new Error("V2_ARTIFACT_ID has an invalid format");
  }
  if (!/^[0-9a-f]{64}$/.test(env.V2_ARTIFACT_SHA256)) {
    throw new Error("V2_ARTIFACT_SHA256 must be a lowercase SHA-256 digest");
  }
  if (
    process.env.NODE_ENV === "production" &&
    (
      env.V2_APPLICATION_ID === "00000000-0000-0000-0000-000000000000" ||
      env.V2_ARTIFACT_SHA256 === "0".repeat(64)
    )
  ) {
    throw new Error(
      "V2 application and artifact identifiers must not use placeholder values in production"
    );
  }
  if (!env.V2_ARTIFACT_PATH || !isAbsolute(env.V2_ARTIFACT_PATH)) {
    throw new Error(
      "V2_ARTIFACT_PATH must be an absolute file path when V2_ENABLED is true"
    );
  }
  if (
    env.RAGEAUTH_APPLICATION_ID &&
    env.V2_APPLICATION_ID !== env.RAGEAUTH_APPLICATION_ID
  ) {
    throw new Error(
      "V2_APPLICATION_ID must match RAGEAUTH_APPLICATION_ID"
    );
  }
  if (
    process.env.NODE_ENV === "production" &&
    !env.REQUIRE_ENCRYPTED_SESSION_PAYLOADS
  ) {
    throw new Error(
      "REQUIRE_ENCRYPTED_SESSION_PAYLOADS must remain enabled for v2 in production"
    );
  }
  if (
    process.env.NODE_ENV === "production" &&
    env.LEGACY_PROTOCOL_ENABLED
  ) {
    throw new Error(
      "LEGACY_PROTOCOL_ENABLED must remain disabled when v2 is enabled in production"
    );
  }
}
if (
  env.TRUSTED_CLIENT_MODE !== "off" &&
  process.env.NODE_ENV === "production" &&
  env.TRUSTED_CLIENT_PROXY_SECRET.length < 32
) {
  throw new Error(
    "TRUSTED_CLIENT_PROXY_SECRET must be at least 32 characters when trusted-client mode is enabled in production"
  );
}
if (process.env.NODE_ENV === "production") {
  assertDistinctProductionSecrets([
    ["RAGEAUTH_API_KEY", env.RAGEAUTH_API_KEY],
    ["RAGEAUTH_API_SECRET", env.RAGEAUTH_API_SECRET],
    ["RAGEAUTH_REQUEST_SIGNING_KEY", env.RAGEAUTH_REQUEST_SIGNING_KEY],
    ["RAGEAUTH_RESPONSE_SIGNING_KEY", env.RAGEAUTH_RESPONSE_SIGNING_KEY],
    ["BACKEND_SESSION_SECRET", env.BACKEND_SESSION_SECRET],
    ["SESSION_ENCRYPTION_KEY", env.SESSION_ENCRYPTION_KEY],
    ["LOADER_GATEWAY_ADMIN_KEY", env.LOADER_GATEWAY_ADMIN_KEY],
    [
      "LOADER_GATEWAY_ADMIN_SIGNING_KEY",
      env.LOADER_GATEWAY_ADMIN_SIGNING_KEY
    ],
    ["LOADER_MANIFEST_SIGNING_KEY", env.LOADER_MANIFEST_SIGNING_KEY],
    ["LOG_MONITOR_HASH_KEY", env.LOG_MONITOR_HASH_KEY],
    [
      "LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64",
      env.LOG_MONITOR_CONFIG_ENCRYPTION_KEY_B64
    ],
    ["TRUSTED_CLIENT_PROXY_SECRET", env.TRUSTED_CLIENT_PROXY_SECRET],
    ["V2_SIGNING_PRIVATE_KEY_B64", env.V2_SIGNING_PRIVATE_KEY_B64],
    [
      "V2_SIGNING_SERVICE_SHARED_KEY_B64",
      env.V2_SIGNING_SERVICE_SHARED_KEY_B64
    ],
    ["V2_ATTESTATION_SHARED_KEY_B64", env.V2_ATTESTATION_SHARED_KEY_B64],
    ["REMOTE_AUDIT_SHARED_KEY_B64", env.REMOTE_AUDIT_SHARED_KEY_B64],
    [
      "V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64",
      env.V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64
    ]
  ]);
}

const configuredLoaderVersions = env.ALLOWED_LOADER_VERSIONS
  .split(",")
  .map((version) => version.trim())
  .filter(Boolean);
export const allowedLoaderVersions = new Set(configuredLoaderVersions);
if (
  configuredLoaderVersions.length < 1 ||
  configuredLoaderVersions.length > 32 ||
  allowedLoaderVersions.size !== configuredLoaderVersions.length ||
  configuredLoaderVersions.some(
    (version) => !/^[0-9A-Za-z._-]{1,32}$/.test(version)
  )
) {
  throw new Error(
    "ALLOWED_LOADER_VERSIONS must contain 1-32 distinct valid versions"
  );
}

export function sessionEncryptionKey(): Buffer {
  const key = Buffer.from(env.SESSION_ENCRYPTION_KEY, "base64");
  if (key.length !== 32) {
    throw new Error(
      "SESSION_ENCRYPTION_KEY must be a base64-encoded 32-byte key",
    );
  }
  return key;
}

function loadFileBackedSecrets(
  source: NodeJS.ProcessEnv
): NodeJS.ProcessEnv {
  const normalized: NodeJS.ProcessEnv = { ...source };
  for (const name of FILE_BACKED_SECRET_NAMES) {
    const fileName = `${name}_FILE`;
    const inlineValue = source[name] ?? "";
    const filePath = source[fileName] ?? "";
    if (inlineValue && filePath) {
      throw new Error(`${name} and ${fileName} cannot both be configured`);
    }
    if (!filePath) {
      continue;
    }
    if (!isAbsolute(filePath)) {
      throw new Error(`${fileName} must be an absolute path`);
    }

    let descriptor: number | null = null;
    let bytes: Buffer | null = null;
    try {
      if (lstatSync(filePath).isSymbolicLink()) {
        throw new Error(`${fileName} must not reference a symbolic link`);
      }
      descriptor = openSync(
        filePath,
        constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)
      );
      const status = fstatSync(descriptor);
      if (
        !status.isFile() ||
        status.size < 1 ||
        status.size > 256 * 1024
      ) {
        throw new Error(
          `${fileName} must reference a non-empty regular file no larger than 256 KiB`
        );
      }
      if (
        process.env.NODE_ENV === "production" &&
        process.platform !== "win32" &&
        (status.mode & 0o077) !== 0
      ) {
        throw new Error(
          `${fileName} must not be readable or writable by group or other users`
        );
      }
      bytes = readFileSync(descriptor);
      let value = bytes.toString("utf8");
      value = value.replace(/\r?\n$/, "");
      if (!value || /[\u0000\r\n]/.test(value)) {
        throw new Error(
          `${fileName} must contain exactly one non-empty UTF-8 value`
        );
      }
      normalized[name] = value;
      fileBackedSecretNames.add(name);
    } finally {
      bytes?.fill(0);
      if (descriptor !== null) {
        closeSync(descriptor);
      }
    }
  }
  return normalized;
}

export function hardwareInventoryEncryptionKey(): Buffer {
  const key = Buffer.from(
    env.V2_HARDWARE_INVENTORY_ENCRYPTION_KEY_B64,
    "base64"
  );
  if (key.length !== 32) {
    key.fill(0);
    throw new Error(
      "V2 hardware inventory encryption is not configured"
    );
  }
  return key;
}

export function loaderManifestSigningKey(): string {
  return env.LOADER_MANIFEST_SIGNING_KEY || env.BACKEND_SESSION_SECRET;
}

export function loaderGatewayAdminSigningKey(): Buffer {
  return Buffer.from(
    env.LOADER_GATEWAY_ADMIN_SIGNING_KEY ||
      env.LOADER_GATEWAY_ADMIN_KEY,
    "utf8"
  );
}

export function internalServiceTlsMaterial(): {
  clientCertificate?: Buffer;
  clientPrivateKey?: Buffer;
  certificateAuthority?: Buffer;
} {
  return {
    clientCertificate: decodeOptionalBase64(
      env.INTERNAL_SERVICE_CLIENT_CERT_B64
    ),
    clientPrivateKey: decodeOptionalBase64(
      env.INTERNAL_SERVICE_CLIENT_KEY_B64
    ),
    certificateAuthority: decodeOptionalBase64(env.INTERNAL_SERVICE_CA_B64)
  };
}

export function redisCertificateAuthority(): Buffer | undefined {
  return decodeOptionalBase64(env.REDIS_CA_B64);
}

export const trustedClientFingerprints = new Set(
  env.TRUSTED_CLIENT_FINGERPRINTS.split(",")
    .map((fingerprint) =>
      normalizeTrustedClientFingerprint(fingerprint.trim())
    )
    .filter(Boolean),
);
const configuredTrustedClientFingerprints =
  env.TRUSTED_CLIENT_FINGERPRINTS.split(",")
    .map((fingerprint) => fingerprint.trim())
    .filter(Boolean);
if (
  configuredTrustedClientFingerprints.length > 64 ||
  configuredTrustedClientFingerprints.some(
    (fingerprint) =>
      normalizeTrustedClientFingerprint(fingerprint) === null
  ) ||
  trustedClientFingerprints.size !==
    configuredTrustedClientFingerprints.length
) {
  throw new Error(
    "TRUSTED_CLIENT_FINGERPRINTS must contain 1-64 distinct SHA-256 certificate fingerprints"
  );
}
if (
  process.env.NODE_ENV === "production" &&
  env.TRUSTED_CLIENT_MODE === "required" &&
  trustedClientFingerprints.size === 0
) {
  throw new Error(
    "TRUSTED_CLIENT_FINGERPRINTS must contain at least one fingerprint when trusted-client mode is required"
  );
}

export function normalizeTrustedClientFingerprint(
  value: string
): string | null {
  const normalized = value.trim().toLowerCase().replaceAll(":", "");
  return /^[0-9a-f]{64}$/.test(normalized) ? normalized : null;
}

export function validateDiscordWebhookUrl(value: string): void {
  if (value.length < 1 || value.length > 2048) {
    throw new Error(
      "LOG_MONITOR_DISCORD_WEBHOOK_URL must be a valid Discord HTTPS webhook URL",
    );
  }
  const url = new URL(value);
  const hostname = url.hostname.toLowerCase();
  const trustedHost =
    hostname === "discord.com" ||
    hostname.endsWith(".discord.com") ||
    hostname === "discordapp.com" ||
    hostname.endsWith(".discordapp.com");
  if (
    url.protocol !== "https:" ||
    !trustedHost ||
    !/^\/api\/webhooks\/\d+\/[A-Za-z0-9._-]+\/?$/.test(url.pathname) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    throw new Error(
      "LOG_MONITOR_DISCORD_WEBHOOK_URL must be a valid Discord HTTPS webhook URL",
    );
  }
}

function isCanonicalBase64(value: string, expectedBytes: number): boolean {
  if (
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      value
    )
  ) {
    return false;
  }
  const decoded = Buffer.from(value, "base64");
  try {
    return (
      decoded.length === expectedBytes &&
      decoded.toString("base64") === value
    );
  } finally {
    decoded.fill(0);
  }
}

function isCanonicalBase64Range(
  value: string,
  minimumBytes: number,
  maximumBytes: number
): boolean {
  if (
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      value
    )
  ) {
    return false;
  }
  const decoded = Buffer.from(value, "base64");
  try {
    return (
      decoded.length >= minimumBytes &&
      decoded.length <= maximumBytes &&
      decoded.toString("base64") === value
    );
  } finally {
    decoded.fill(0);
  }
}

function isCanonicalBase64Url(
  value: string,
  expectedBytes: number
): boolean {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    return false;
  }
  const decoded = Buffer.from(value, "base64url");
  try {
    return (
      decoded.length === expectedBytes &&
      decoded.toString("base64url") === value &&
      !decoded.every((byte) => byte === 0)
    );
  } finally {
    decoded.fill(0);
  }
}

function decodeOptionalBase64(value: string): Buffer | undefined {
  return value ? Buffer.from(value, "base64") : undefined;
}

function validateInternalServiceUrl(name: string, value: string): void {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${name} must be a fixed HTTPS URL`);
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    parsed.pathname === "/"
  ) {
    throw new Error(`${name} must be a fixed HTTPS URL with an explicit path`);
  }
}

function validateTrustedProxyCidrs(value: string): void {
  const entries = value.split(",").map((entry) => entry.trim());
  if (
    entries.length < 1 ||
    entries.length > 32 ||
    entries.some((entry) => !isValidProxyEntry(entry))
  ) {
    throw new Error(
      "TRUSTED_PROXY_CIDRS must contain valid named ranges, IP addresses, or CIDRs"
    );
  }
}

function isValidProxyEntry(value: string): boolean {
  if (["loopback", "linklocal", "uniquelocal"].includes(value)) {
    return true;
  }
  const parts = value.split("/");
  const address = parts[0];
  if (!address || address.includes("%")) {
    return false;
  }
  if (parts.length === 1) {
    return isIP(address) !== 0;
  }
  const prefixText = parts[1];
  if (
    parts.length !== 2 ||
    !prefixText ||
    !/^(?:0|[1-9][0-9]{0,2})$/.test(prefixText)
  ) {
    return false;
  }
  const family = isIP(address);
  const prefix = Number(prefixText);
  return (
    (family === 4 && prefix >= 1 && prefix <= 32) ||
    (family === 6 && prefix >= 1 && prefix <= 128)
  );
}

function validateCoreHostHeader(value: string): void {
  if (!value) {
    return;
  }
  if (
    value.length > 255 ||
    /[\u0000-\u0020\u007f]/.test(value)
  ) {
    throw new Error("RAGEAUTH_HOST_HEADER must be a valid host authority");
  }
  try {
    const parsed = new URL(`https://${value}`);
    if (
      parsed.host.toLowerCase() !== value.toLowerCase() ||
      parsed.pathname !== "/" ||
      parsed.search ||
      parsed.hash ||
      parsed.username ||
      parsed.password
    ) {
      throw new Error();
    }
  } catch {
    throw new Error("RAGEAUTH_HOST_HEADER must be a valid host authority");
  }
}

function validateCoreUrl(
  value: string,
  name = "RAGEAUTH_BASE_URL"
): void {
  const url = new URL(value);
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (
      process.env.NODE_ENV === "production" &&
      url.protocol !== "https:"
    )
  ) {
    throw new Error(
      `${name} must be an HTTPS URL without credentials, query, or fragment in production`
    );
  }
}

function validateCoreHealthUrl(
  value: string,
  coreBaseUrl: string,
  name = "RAGEAUTH_HEALTH_URL"
): void {
  const url = new URL(value);
  const core = new URL(coreBaseUrl);
  if (
    url.origin !== core.origin ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (
      process.env.NODE_ENV === "production" &&
      url.protocol !== "https:"
    )
  ) {
    throw new Error(
      `${name} must be a same-origin HTTPS URL without credentials, query, or fragment in production`
    );
  }
}

function validateRedisUrl(name: string, value: string): void {
  const url = new URL(value);
  const databasePathValid =
    url.pathname === "" ||
    (
      /^\/(?:0|[1-9][0-9]{0,2})$/.test(url.pathname) &&
      Number(url.pathname.slice(1)) <= 255
    );
  if (
    !["redis:", "rediss:"].includes(url.protocol) ||
    !url.hostname ||
    url.search ||
    url.hash ||
    !databasePathValid ||
    url.username.length > 128 ||
    url.password.length > 512 ||
    (
      process.env.NODE_ENV === "production" &&
      (
        url.protocol !== "rediss:" ||
        !url.username ||
        url.username.toLowerCase() === "default" ||
        url.password.length < 32
      )
    )
  ) {
    throw new Error(
      `${name} must use rediss:// with a dedicated ACL user and a password of at least 32 characters in production`
    );
  }
}

function validateServiceSpkiPins(
  serviceName: string,
  primary: string,
  backup: string,
  requireBackup: boolean
): void {
  if (!isCanonicalBase64(primary, 32)) {
    throw new Error(
      `${serviceName} requires a canonical 32-byte primary SPKI pin`
    );
  }
  if (backup && !isCanonicalBase64(backup, 32)) {
    throw new Error(
      `${serviceName} backup SPKI pin must be canonical base64 for 32 bytes`
    );
  }
  if (requireBackup && !backup) {
    throw new Error(
      `${serviceName} requires a backup SPKI pin for production rotation`
    );
  }
  if (backup && backup === primary) {
    throw new Error(`${serviceName} SPKI pins must be distinct`);
  }
}

function assertDistinctProductionSecrets(
  entries: Array<[name: string, value: string]>
): void {
  const seen = new Map<string, string>();
  for (const [name, value] of entries) {
    if (!value) {
      continue;
    }
    if (isObviouslyUnsafeSecret(value)) {
      throw new Error(
        `${name} must not use a placeholder or low-diversity value in production`
      );
    }
    const previous = seen.get(value);
    if (previous) {
      throw new Error(
        `${name} must be distinct from ${previous} in production`
      );
    }
    seen.set(value, name);
  }
}

function isObviouslyUnsafeSecret(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  if (
    normalized !== value.toLowerCase() ||
    normalized.length < 16 ||
    new Set(value).size < 8
  ) {
    return true;
  }
  return [
    "replace",
    "change-me",
    "changeme",
    "example",
    "insert_",
    "insert-",
    "your_",
    "your-",
    "password",
    "test-secret",
    "placeholder"
  ].some((marker) => normalized.includes(marker));
}
