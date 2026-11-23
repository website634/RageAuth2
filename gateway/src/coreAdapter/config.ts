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

const FILE_BACKED_SECRETS = [
  "CORE_ADAPTER_INBOUND_API_KEY",
  "CORE_ADAPTER_INBOUND_API_SECRET",
  "CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64",
  "CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64",
  "CORE_ADAPTER_SERVER_CERT_B64",
  "CORE_ADAPTER_SERVER_KEY_B64",
  "CORE_ADAPTER_CLIENT_CA_B64",
  "CORE_ADAPTER_REDIS_URL",
  "CORE_ADAPTER_REDIS_CA_B64",
  "CORE_ADAPTER_SESSION_INDEX_KEY_B64",
  "CORE_ADAPTER_SESSION_ENCRYPTION_KEY_B64",
  "CORE_ADAPTER_SESSION_RECORD_SIGNING_KEY_B64",
  "CORE_ADAPTER_UPSTREAM_API_KEY",
  "CORE_ADAPTER_UPSTREAM_API_SECRET",
  "CORE_ADAPTER_UPSTREAM_REQUEST_SIGNING_KEY_B64",
  "CORE_ADAPTER_UPSTREAM_RESPONSE_SIGNING_KEY_B64",
  "CORE_ADAPTER_UPSTREAM_CA_B64"
] as const;

const ALLOWED_UPSTREAM_INTEGRATION_PATHS = new Set([
  "/api/integration/",
  "/v2-control-api/integration/"
]);

export type CoreAdapterConfig = {
  production: boolean;
  bindHost: string;
  port: number;
  healthPort: number;
  maxInFlight: number;
  maxRequestBytes: number;
  maxResponseBytes: number;
  maxFileBytes: number;
  maxFileResponseBytes: number;
  requestTimeoutMs: number;
  signatureWindowSeconds: number;
  inboundApiKey: Buffer;
  inboundApiSecret: Buffer;
  inboundRequestSigningKey: Buffer;
  responseSigningKey: Buffer;
  serverCertificate: Buffer;
  serverPrivateKey: Buffer;
  clientCertificateAuthority: Buffer;
  allowedClientFingerprints: ReadonlySet<string>;
  redisUrl: string;
  redisCertificateAuthority: Buffer;
  redisPrefix: string;
  sessionIndexKey: Buffer;
  sessionEncryptionKey: Buffer;
  sessionRecordSigningKey: Buffer;
  sessionTtlSeconds: number;
  rotationRecoveryTtlSeconds: number;
  upstreamBaseUrl: URL;
  upstreamHealthUrl: URL;
  upstreamApiKey: Buffer;
  upstreamApiSecret: Buffer;
  upstreamRequestSigningKey: Buffer;
  upstreamResponseSigningKey: Buffer | null;
  upstreamHostHeader: string;
  upstreamCertificateAuthority: Buffer | null;
  upstreamTlsPins: readonly Buffer[];
};

export function loadCoreAdapterConfig(
  source: NodeJS.ProcessEnv = process.env
): CoreAdapterConfig {
  const production = source.NODE_ENV === "production";
  const fileBacked = new Set<string>();
  const normalized = loadFileBackedSecrets(source, fileBacked, production);
  const requireFiles = readBoolean(
    normalized,
    "CORE_ADAPTER_REQUIRE_FILE_BACKED_SECRETS",
    production
  );
  if (production && !requireFiles) {
    throw new Error(
      "CORE_ADAPTER_REQUIRE_FILE_BACKED_SECRETS must remain enabled in production"
    );
  }
  if (requireFiles) {
    for (const name of FILE_BACKED_SECRETS) {
      const value = normalized[name] ?? "";
      if (value && !fileBacked.has(name)) {
        throw new Error(`${name} must be supplied through ${name}_FILE`);
      }
    }
  }

  const inboundApiKey = readSecret(normalized, "CORE_ADAPTER_INBOUND_API_KEY", 16);
  const inboundApiSecret = readSecret(
    normalized,
    "CORE_ADAPTER_INBOUND_API_SECRET",
    32
  );
  const inboundRequestSigningKey = readBase64Secret(
    normalized,
    "CORE_ADAPTER_INBOUND_REQUEST_SIGNING_KEY_B64",
    32
  );
  const responseSigningKey = readBase64Secret(
    normalized,
    "CORE_ADAPTER_RESPONSE_SIGNING_KEY_B64",
    32
  );
  const serverCertificate = readPem(
    normalized,
    "CORE_ADAPTER_SERVER_CERT_B64",
    "CERTIFICATE"
  );
  const serverPrivateKey = readPrivateKeyPem(
    normalized,
    "CORE_ADAPTER_SERVER_KEY_B64"
  );
  const clientCertificateAuthority = readPem(
    normalized,
    "CORE_ADAPTER_CLIENT_CA_B64",
    "CERTIFICATE"
  );
  const redisUrl = required(normalized, "CORE_ADAPTER_REDIS_URL", 2048);
  const redisCertificateAuthority = readPem(
    normalized,
    "CORE_ADAPTER_REDIS_CA_B64",
    "CERTIFICATE"
  );
  validateRedisUrl(redisUrl, production);
  const sessionIndexKey = readBase64Secret(
    normalized,
    "CORE_ADAPTER_SESSION_INDEX_KEY_B64",
    32
  );
  const sessionEncryptionKey = readBase64Secret(
    normalized,
    "CORE_ADAPTER_SESSION_ENCRYPTION_KEY_B64",
    32
  );
  const sessionRecordSigningKey = readBase64Secret(
    normalized,
    "CORE_ADAPTER_SESSION_RECORD_SIGNING_KEY_B64",
    32
  );

  const upstreamBaseUrl = parseFixedUrl(
    normalized,
    "CORE_ADAPTER_UPSTREAM_BASE_URL",
    production
  );
  const upstreamHealthUrl = parseFixedUrl(
    normalized,
    "CORE_ADAPTER_UPSTREAM_HEALTH_URL",
    production
  );
  if (upstreamBaseUrl.origin !== upstreamHealthUrl.origin) {
    throw new Error(
      "CORE_ADAPTER_UPSTREAM_HEALTH_URL must use the upstream base URL origin"
    );
  }
  if (!ALLOWED_UPSTREAM_INTEGRATION_PATHS.has(upstreamBaseUrl.pathname)) {
    throw new Error(
      "CORE_ADAPTER_UPSTREAM_BASE_URL must use an approved integration path"
    );
  }
  const upstreamApiKey = readSecret(
    normalized,
    "CORE_ADAPTER_UPSTREAM_API_KEY",
    16
  );
  const upstreamApiSecret = readSecret(
    normalized,
    "CORE_ADAPTER_UPSTREAM_API_SECRET",
    32
  );
  const upstreamRequestSigningKey = readBase64Secret(
    normalized,
    "CORE_ADAPTER_UPSTREAM_REQUEST_SIGNING_KEY_B64",
    32
  );
  const upstreamResponseSigningKeyValue =
    normalized.CORE_ADAPTER_UPSTREAM_RESPONSE_SIGNING_KEY_B64 ?? "";
  const upstreamResponseSigningKey = upstreamResponseSigningKeyValue
    ? decodeCanonicalBase64(
        upstreamResponseSigningKeyValue,
        "CORE_ADAPTER_UPSTREAM_RESPONSE_SIGNING_KEY_B64",
        32
      )
    : null;
  const upstreamCertificateAuthorityValue =
    normalized.CORE_ADAPTER_UPSTREAM_CA_B64 ?? "";
  const upstreamCertificateAuthority = upstreamCertificateAuthorityValue
    ? readPem(normalized, "CORE_ADAPTER_UPSTREAM_CA_B64", "CERTIFICATE")
    : null;
  const upstreamTlsPins = [
    required(
      normalized,
      "CORE_ADAPTER_UPSTREAM_TLS_SPKI_SHA256_B64",
      128
    ),
    required(
      normalized,
      "CORE_ADAPTER_UPSTREAM_TLS_BACKUP_SPKI_SHA256_B64",
      128
    )
  ].map((value, index) =>
    decodeCanonicalBase64(
      value,
      index === 0
        ? "CORE_ADAPTER_UPSTREAM_TLS_SPKI_SHA256_B64"
        : "CORE_ADAPTER_UPSTREAM_TLS_BACKUP_SPKI_SHA256_B64",
      32
    )
  );
  if (upstreamTlsPins[0]!.equals(upstreamTlsPins[1]!)) {
    throw new Error("Core adapter upstream TLS rotation pins must be distinct");
  }

  const allowedClientFingerprints = parseFingerprints(
    required(
      normalized,
      "CORE_ADAPTER_ALLOWED_CLIENT_CERT_SHA256",
      1024
    )
  );
  const upstreamHostHeader = normalized.CORE_ADAPTER_UPSTREAM_HOST_HEADER ?? "";
  validateHostHeader(upstreamHostHeader);
  const redisPrefix =
    normalized.CORE_ADAPTER_REDIS_PREFIX ?? "rageauth:v2:core-adapter";
  if (!/^[A-Za-z0-9:_-]{8,96}$/.test(redisPrefix)) {
    throw new Error("CORE_ADAPTER_REDIS_PREFIX has an invalid format");
  }

  const distinctSecrets = [
    inboundApiKey,
    inboundApiSecret,
    inboundRequestSigningKey,
    responseSigningKey,
    upstreamApiKey,
    upstreamApiSecret,
    upstreamRequestSigningKey,
    sessionIndexKey,
    sessionEncryptionKey,
    sessionRecordSigningKey,
    ...(upstreamResponseSigningKey ? [upstreamResponseSigningKey] : [])
  ];
  assertDistinctSecrets(distinctSecrets);

  const bindHost = normalized.CORE_ADAPTER_BIND_HOST ?? "0.0.0.0";
  if (
    isIP(bindHost) === 0 ||
    (production && bindHost !== "0.0.0.0" && bindHost !== "::")
  ) {
    throw new Error(
      "CORE_ADAPTER_BIND_HOST must be a literal listen address and must expose the container port in production"
    );
  }
  const port = readInteger(normalized, "CORE_ADAPTER_PORT", 3100, 1, 65535);
  const healthPort = readInteger(
    normalized,
    "CORE_ADAPTER_HEALTH_PORT",
    3101,
    1,
    65535
  );
  if (port === healthPort) {
    throw new Error("Core adapter API and liveness ports must be distinct");
  }
  const sessionTtlSeconds = readInteger(
    normalized,
    "CORE_ADAPTER_SESSION_TTL_SECONDS",
    86_400,
    600,
    7 * 24 * 60 * 60
  );
  const rotationRecoveryTtlSeconds = readInteger(
    normalized,
    "CORE_ADAPTER_ROTATION_RECOVERY_TTL_SECONDS",
    900,
    120,
    24 * 60 * 60
  );
  if (rotationRecoveryTtlSeconds >= sessionTtlSeconds) {
    throw new Error(
      "Core-adapter rotation recovery TTL must be shorter than its active-session TTL"
    );
  }
  const maxFileBytes = readInteger(
    normalized,
    "CORE_ADAPTER_MAX_FILE_BYTES",
    16 * 1024 * 1024,
    1024,
    64 * 1024 * 1024
  );
  const maxFileResponseBytes = readInteger(
    normalized,
    "CORE_ADAPTER_MAX_FILE_RESPONSE_BYTES",
    24 * 1024 * 1024,
    4096,
    96 * 1024 * 1024
  );
  const minimumFileResponseBytes = Math.ceil(maxFileBytes / 3) * 4 + 4096;
  if (maxFileResponseBytes < minimumFileResponseBytes) {
    throw new Error(
      "CORE_ADAPTER_MAX_FILE_RESPONSE_BYTES is too small for CORE_ADAPTER_MAX_FILE_BYTES"
    );
  }

  return {
    production,
    bindHost,
    port,
    healthPort,
    maxInFlight: readInteger(
      normalized,
      "CORE_ADAPTER_MAX_IN_FLIGHT",
      64,
      1,
      512
    ),
    maxRequestBytes: readInteger(
      normalized,
      "CORE_ADAPTER_MAX_REQUEST_BYTES",
      64 * 1024,
      1024,
      1024 * 1024
    ),
    maxResponseBytes: readInteger(
      normalized,
      "CORE_ADAPTER_MAX_RESPONSE_BYTES",
      64 * 1024,
      1024,
      1024 * 1024
    ),
    maxFileBytes,
    maxFileResponseBytes,
    requestTimeoutMs: readInteger(
      normalized,
      "CORE_ADAPTER_REQUEST_TIMEOUT_MS",
      8_000,
      500,
      30_000
    ),
    signatureWindowSeconds: readInteger(
      normalized,
      "CORE_ADAPTER_SIGNATURE_WINDOW_SECONDS",
      30,
      5,
      120
    ),
    inboundApiKey,
    inboundApiSecret,
    inboundRequestSigningKey,
    responseSigningKey,
    serverCertificate,
    serverPrivateKey,
    clientCertificateAuthority,
    allowedClientFingerprints,
    redisUrl,
    redisCertificateAuthority,
    redisPrefix,
    sessionIndexKey,
    sessionEncryptionKey,
    sessionRecordSigningKey,
    sessionTtlSeconds,
    rotationRecoveryTtlSeconds,
    upstreamBaseUrl,
    upstreamHealthUrl,
    upstreamApiKey,
    upstreamApiSecret,
    upstreamRequestSigningKey,
    upstreamResponseSigningKey,
    upstreamHostHeader,
    upstreamCertificateAuthority,
    upstreamTlsPins
  };
}

function loadFileBackedSecrets(
  source: NodeJS.ProcessEnv,
  fileBacked: Set<string>,
  production: boolean
): NodeJS.ProcessEnv {
  const normalized: NodeJS.ProcessEnv = { ...source };
  for (const name of FILE_BACKED_SECRETS) {
    const fileName = `${name}_FILE`;
    const inlineValue = source[name] ?? "";
    const path = source[fileName] ?? "";
    if (inlineValue && path) {
      throw new Error(`${name} and ${fileName} cannot both be configured`);
    }
    if (!path) {
      continue;
    }
    if (!isAbsolute(path)) {
      throw new Error(`${fileName} must be an absolute path`);
    }
    let descriptor: number | null = null;
    let bytes: Buffer | null = null;
    try {
      if (lstatSync(path).isSymbolicLink()) {
        throw new Error(`${fileName} must not reference a symbolic link`);
      }
      descriptor = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      const status = fstatSync(descriptor);
      if (!status.isFile() || status.size < 1 || status.size > 256 * 1024) {
        throw new Error(
          `${fileName} must reference a non-empty regular file no larger than 256 KiB`
        );
      }
      if (
        production &&
        process.platform !== "win32" &&
        (status.mode & 0o077) !== 0
      ) {
        throw new Error(
          `${fileName} must not be readable or writable by group or other users`
        );
      }
      bytes = readFileSync(descriptor);
      let value = bytes.toString("utf8").replace(/\r?\n$/, "");
      if (!value || /[\u0000\r\n]/.test(value)) {
        throw new Error(
          `${fileName} must contain exactly one non-empty UTF-8 value`
        );
      }
      normalized[name] = value;
      fileBacked.add(name);
    } finally {
      bytes?.fill(0);
      if (descriptor !== null) {
        closeSync(descriptor);
      }
    }
  }
  return normalized;
}

function readBoolean(
  source: NodeJS.ProcessEnv,
  name: string,
  fallback: boolean
): boolean {
  const value = source[name];
  if (value === undefined || value === "") {
    return fallback;
  }
  if (value !== "true" && value !== "false") {
    throw new Error(`${name} must be true or false`);
  }
  return value === "true";
}

function readInteger(
  source: NodeJS.ProcessEnv,
  name: string,
  fallback: number,
  minimum: number,
  maximum: number
): number {
  const raw = source[name];
  if (raw === undefined || raw === "") {
    return fallback;
  }
  if (!/^(?:0|[1-9][0-9]*)$/.test(raw)) {
    throw new Error(`${name} must be an integer`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(`${name} is outside the allowed range`);
  }
  return value;
}

function required(
  source: NodeJS.ProcessEnv,
  name: string,
  maximumLength: number
): string {
  const value = source[name] ?? "";
  if (!value || value.length > maximumLength || /[\u0000\r\n]/.test(value)) {
    throw new Error(`${name} is missing or invalid`);
  }
  return value;
}

function readSecret(
  source: NodeJS.ProcessEnv,
  name: string,
  minimumLength: number
): Buffer {
  const value = required(source, name, 2048);
  if (
    value.length < minimumLength ||
    /placeholder|replace|example/i.test(value) ||
    new Set(value).size < 8
  ) {
    throw new Error(`${name} is too short or contains a placeholder`);
  }
  return Buffer.from(value, "utf8");
}

function readBase64Secret(
  source: NodeJS.ProcessEnv,
  name: string,
  bytes: number
): Buffer {
  return decodeCanonicalBase64(required(source, name, 2048), name, bytes);
}

function decodeCanonicalBase64(
  value: string,
  name: string,
  expectedBytes: number
): Buffer {
  if (
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      value
    )
  ) {
    throw new Error(`${name} must be canonical base64`);
  }
  const decoded = Buffer.from(value, "base64");
  if (
    decoded.length !== expectedBytes ||
    decoded.toString("base64") !== value ||
    decoded.every((byte) => byte === 0)
  ) {
    decoded.fill(0);
    throw new Error(`${name} must encode exactly ${expectedBytes} non-zero bytes`);
  }
  return decoded;
}

function readPem(
  source: NodeJS.ProcessEnv,
  name: string,
  label: string
): Buffer {
  const value = required(source, name, 512 * 1024);
  const decoded = decodeCanonicalBase64Range(value, name, 32, 256 * 1024);
  const text = decoded.toString("utf8");
  if (
    !text.includes(`-----BEGIN ${label}-----`) ||
    !text.includes(`-----END ${label}-----`) ||
    text.includes("\u0000")
  ) {
    decoded.fill(0);
    throw new Error(`${name} does not contain a valid PEM envelope`);
  }
  return decoded;
}

function readPrivateKeyPem(source: NodeJS.ProcessEnv, name: string): Buffer {
  const value = required(source, name, 512 * 1024);
  const decoded = decodeCanonicalBase64Range(value, name, 32, 256 * 1024);
  const text = decoded.toString("utf8");
  if (
    !/-----BEGIN (?:EC |RSA |)PRIVATE KEY-----/.test(text) ||
    !/-----END (?:EC |RSA |)PRIVATE KEY-----/.test(text) ||
    text.includes("\u0000")
  ) {
    decoded.fill(0);
    throw new Error(`${name} does not contain a valid private-key PEM envelope`);
  }
  return decoded;
}

function decodeCanonicalBase64Range(
  value: string,
  name: string,
  minimumBytes: number,
  maximumBytes: number
): Buffer {
  if (
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      value
    )
  ) {
    throw new Error(`${name} must be canonical base64`);
  }
  const decoded = Buffer.from(value, "base64");
  if (
    decoded.length < minimumBytes ||
    decoded.length > maximumBytes ||
    decoded.toString("base64") !== value
  ) {
    decoded.fill(0);
    throw new Error(`${name} has an invalid decoded size`);
  }
  return decoded;
}

function parseFixedUrl(
  source: NodeJS.ProcessEnv,
  name: string,
  production: boolean
): URL {
  const parsed = new URL(required(source, name, 2048));
  if (
    !parsed.hostname ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    (production && parsed.protocol !== "https:") ||
    (!production && !["http:", "https:"].includes(parsed.protocol))
  ) {
    throw new Error(`${name} must be a fixed ${production ? "HTTPS" : "HTTP(S)"} URL`);
  }
  return parsed;
}

function validateRedisUrl(value: string, production: boolean): void {
  const parsed = new URL(value);
  const database = parsed.pathname.replace(/^\//, "");
  if (
    !parsed.hostname ||
    parsed.search ||
    parsed.hash ||
    !/^(?:|0|[1-9][0-9]{0,2})$/.test(database) ||
    (database && Number(database) > 255) ||
    (production && parsed.protocol !== "rediss:") ||
    (!production && !["redis:", "rediss:"].includes(parsed.protocol))
  ) {
    throw new Error("CORE_ADAPTER_REDIS_URL is invalid");
  }
  if (
    production &&
    (
      !parsed.username ||
      parsed.username === "default" ||
      parsed.password.length < 32 ||
      isIP(parsed.hostname) !== 0
    )
  ) {
    throw new Error(
      "Production core-adapter Redis requires TLS, DNS identity, a dedicated ACL user, and a strong password"
    );
  }
}

function parseFingerprints(value: string): ReadonlySet<string> {
  const entries = value.split(",").map((entry) =>
    entry.trim().toLowerCase().replaceAll(":", "")
  );
  const values = new Set(entries);
  if (
    entries.length < 1 ||
    entries.length > 8 ||
    values.size !== entries.length ||
    entries.some((entry) => !/^[a-f0-9]{64}$/.test(entry))
  ) {
    throw new Error(
      "CORE_ADAPTER_ALLOWED_CLIENT_CERT_SHA256 must contain 1-8 distinct SHA-256 fingerprints"
    );
  }
  return values;
}

function validateHostHeader(value: string): void {
  if (!value) {
    return;
  }
  if (value.length > 255 || /[\u0000-\u0020\u007f]/.test(value)) {
    throw new Error("CORE_ADAPTER_UPSTREAM_HOST_HEADER is invalid");
  }
  const parsed = new URL(`https://${value}`);
  if (
    parsed.host.toLowerCase() !== value.toLowerCase() ||
    parsed.pathname !== "/" ||
    parsed.search ||
    parsed.hash ||
    parsed.username ||
    parsed.password
  ) {
    throw new Error("CORE_ADAPTER_UPSTREAM_HOST_HEADER is invalid");
  }
}

function assertDistinctSecrets(secrets: readonly Buffer[]): void {
  for (let left = 0; left < secrets.length; left += 1) {
    for (let right = left + 1; right < secrets.length; right += 1) {
      const a = secrets[left]!;
      const b = secrets[right]!;
      if (a.length === b.length && a.equals(b)) {
        throw new Error("Core adapter production secrets must be distinct");
      }
    }
  }
}
