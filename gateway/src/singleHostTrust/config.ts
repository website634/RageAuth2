import crypto, { type KeyObject } from "node:crypto";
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

export type TrustServiceRole = "signer" | "audit";

export type TrustServiceConfig = {
  role: TrustServiceRole;
  port: number;
  healthPort: number;
  requestPath: string;
  signatureWindowSeconds: number;
  maxInFlight: number;
  maxRequestsPerMinute: number;
  serverCertificate: Buffer;
  serverPrivateKey: Buffer;
  clientCertificateAuthority: Buffer;
  allowedClientFingerprints: ReadonlySet<string>;
  sharedKey: Buffer;
  redisUrl: string;
  redisCertificateAuthority: Buffer;
  redisPrefix: string;
  signingKeyId?: string;
  signingApplicationId?: string;
  signingPrivateKey?: KeyObject;
  auditPath?: string;
  auditChainKey?: Buffer;
  auditRecordKey?: Buffer;
  auditMaxBytes?: number;
};

const SECRET_FILE_NAMES = [
  "TRUST_SERVICE_SERVER_CERT_PEM",
  "TRUST_SERVICE_SERVER_KEY_PEM",
  "TRUST_SERVICE_CLIENT_CA_PEM",
  "TRUST_SERVICE_SHARED_KEY_B64",
  "TRUST_SERVICE_REDIS_URL",
  "TRUST_SERVICE_REDIS_CA_PEM",
  "TRUST_SIGNING_PRIVATE_KEY_PEM",
  "TRUST_SIGNING_PRIVATE_KEY_PASSPHRASE",
  "TRUST_AUDIT_CHAIN_KEY_B64",
  "TRUST_AUDIT_RECORD_KEY"
] as const;

export function loadTrustServiceConfig(
  source: NodeJS.ProcessEnv = process.env
): TrustServiceConfig {
  const production = source.NODE_ENV === "production";
  if (production && source.DEPLOYMENT_SECURITY_PROFILE !== "single-host-hardened") {
    throw new Error(
      "The local trust service may run in production only under the single-host-hardened profile"
    );
  }
  const role = source.TRUST_SERVICE_ROLE;
  if (role !== "signer" && role !== "audit") {
    throw new Error("TRUST_SERVICE_ROLE must be signer or audit");
  }

  const normalized = loadFileBackedSecrets(source, production);
  const port = readInteger(normalized, "TRUST_SERVICE_PORT", 3200, 1, 65535);
  const healthPort = readInteger(
    normalized,
    "TRUST_SERVICE_HEALTH_PORT",
    3201,
    1,
    65535
  );
  if (port === healthPort) {
    throw new Error("Trust-service API and health ports must be distinct");
  }

  const serverCertificate = readPem(
    normalized,
    "TRUST_SERVICE_SERVER_CERT_PEM",
    "CERTIFICATE"
  );
  const serverPrivateKey = readPrivateKeyPem(
    normalized,
    "TRUST_SERVICE_SERVER_KEY_PEM"
  );
  const clientCertificateAuthority = readPem(
    normalized,
    "TRUST_SERVICE_CLIENT_CA_PEM",
    "CERTIFICATE"
  );
  verifyKeyPair(serverCertificate, serverPrivateKey, "Trust-service TLS");

  const sharedKey = readCanonicalBase64Secret(
    normalized,
    "TRUST_SERVICE_SHARED_KEY_B64",
    32
  );
  const redisUrl = required(normalized, "TRUST_SERVICE_REDIS_URL", 2048);
  validateRedisUrl(redisUrl, production);
  const redisCertificateAuthority = readPem(
    normalized,
    "TRUST_SERVICE_REDIS_CA_PEM",
    "CERTIFICATE"
  );
  const redisPrefix = normalized.TRUST_SERVICE_REDIS_PREFIX ??
    `rageauth:v2:trust:${role}`;
  if (!/^[A-Za-z0-9:_-]{12,96}$/.test(redisPrefix)) {
    throw new Error("TRUST_SERVICE_REDIS_PREFIX has an invalid format");
  }

  const common: TrustServiceConfig = {
    role,
    port,
    healthPort,
    requestPath:
      role === "signer" ? "/internal/signing/v1" : "/internal/audit/v1",
    signatureWindowSeconds: readInteger(
      normalized,
      "TRUST_SERVICE_SIGNATURE_WINDOW_SECONDS",
      30,
      5,
      120
    ),
    maxInFlight: readInteger(
      normalized,
      "TRUST_SERVICE_MAX_IN_FLIGHT",
      64,
      1,
      256
    ),
    maxRequestsPerMinute: readInteger(
      normalized,
      "TRUST_SERVICE_MAX_REQUESTS_PER_MINUTE",
      role === "signer" ? 6000 : 1200,
      30,
      100_000
    ),
    serverCertificate,
    serverPrivateKey,
    clientCertificateAuthority,
    allowedClientFingerprints: parseFingerprints(
      required(
        normalized,
        "TRUST_SERVICE_ALLOWED_CLIENT_CERT_SHA256",
        1024
      )
    ),
    sharedKey,
    redisUrl,
    redisCertificateAuthority,
    redisPrefix
  };

  if (role === "signer") {
    const signingKeyId = required(normalized, "TRUST_SIGNING_KEY_ID", 32);
    if (!/^[A-Za-z0-9_-]{1,32}$/.test(signingKeyId)) {
      throw new Error("TRUST_SIGNING_KEY_ID has an invalid format");
    }
    const signingApplicationId = required(
      normalized,
      "TRUST_SIGNING_APPLICATION_ID",
      64
    );
    if (!isNonNilUuid(signingApplicationId)) {
      throw new Error("TRUST_SIGNING_APPLICATION_ID must be a non-nil UUID");
    }
    const passphrase = Buffer.from(
      required(
        normalized,
        "TRUST_SIGNING_PRIVATE_KEY_PASSPHRASE",
        1024
      ),
      "utf8"
    );
    if (passphrase.length < 32) {
      passphrase.fill(0);
      throw new Error("The software signing-key passphrase is too short");
    }
    let signingPrivateKey: KeyObject;
    try {
      signingPrivateKey = crypto.createPrivateKey({
        key: required(
          normalized,
          "TRUST_SIGNING_PRIVATE_KEY_PEM",
          32 * 1024
        ),
        format: "pem",
        passphrase
      });
    } catch {
      throw new Error("The encrypted software signing key could not be opened");
    } finally {
      passphrase.fill(0);
    }
    if (signingPrivateKey.asymmetricKeyType !== "ed25519") {
      throw new Error("The software signing key must be Ed25519");
    }
    return {
      ...common,
      signingKeyId,
      signingApplicationId,
      signingPrivateKey
    };
  }

  const auditPath = required(normalized, "TRUST_AUDIT_LOG_PATH", 4096);
  if (!isAbsolute(auditPath)) {
    throw new Error("TRUST_AUDIT_LOG_PATH must be absolute");
  }
  const auditChainKey = readCanonicalBase64Secret(
    normalized,
    "TRUST_AUDIT_CHAIN_KEY_B64",
    32
  );
  const auditRecordKey = Buffer.from(
    required(normalized, "TRUST_AUDIT_RECORD_KEY", 4096),
    "utf8"
  );
  if (auditRecordKey.length < 32) {
    auditRecordKey.fill(0);
    throw new Error("TRUST_AUDIT_RECORD_KEY must be at least 32 bytes");
  }
  if (auditChainKey.equals(sharedKey)) {
    throw new Error("Audit chain and service-authentication keys must be distinct");
  }
  return {
    ...common,
    auditPath,
    auditChainKey,
    auditRecordKey,
    auditMaxBytes: readInteger(
      normalized,
      "TRUST_AUDIT_MAX_BYTES",
      512 * 1024 * 1024,
      1024 * 1024,
      4 * 1024 * 1024 * 1024
    )
  };
}

function loadFileBackedSecrets(
  source: NodeJS.ProcessEnv,
  production: boolean
): NodeJS.ProcessEnv {
  const normalized: NodeJS.ProcessEnv = { ...source };
  for (const name of SECRET_FILE_NAMES) {
    const inline = source[name] ?? "";
    const path = source[`${name}_FILE`] ?? "";
    if (inline && path) {
      throw new Error(`${name} and ${name}_FILE cannot both be configured`);
    }
    if (!path) {
      if (production && inline) {
        throw new Error(`${name} must be supplied through ${name}_FILE`);
      }
      continue;
    }
    if (!isAbsolute(path)) {
      throw new Error(`${name}_FILE must be absolute`);
    }
    let descriptor: number | null = null;
    let bytes: Buffer | null = null;
    try {
      if (lstatSync(path).isSymbolicLink()) {
        throw new Error(`${name}_FILE must not reference a symbolic link`);
      }
      descriptor = openSync(
        path,
        constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)
      );
      const status = fstatSync(descriptor);
      if (!status.isFile() || status.size < 1 || status.size > 256 * 1024) {
        throw new Error(`${name}_FILE must reference a bounded regular file`);
      }
      if (
        production &&
        process.platform !== "win32" &&
        (status.mode & 0o077) !== 0
      ) {
        throw new Error(`${name}_FILE permissions are too broad`);
      }
      bytes = readFileSync(descriptor);
      const value = bytes.toString("utf8").replace(/\r?\n$/, "");
      if (!value || /\u0000/.test(value)) {
        throw new Error(`${name}_FILE is empty or malformed`);
      }
      normalized[name] = value;
    } finally {
      bytes?.fill(0);
      if (descriptor !== null) {
        closeSync(descriptor);
      }
    }
  }
  return normalized;
}

function required(
  source: NodeJS.ProcessEnv,
  name: string,
  maximumBytes: number
): string {
  const value = source[name] ?? "";
  if (!value || Buffer.byteLength(value, "utf8") > maximumBytes) {
    throw new Error(`${name} is missing or exceeds its size limit`);
  }
  return value;
}

function readInteger(
  source: NodeJS.ProcessEnv,
  name: string,
  fallback: number,
  minimum: number,
  maximum: number
): number {
  const text = source[name] ?? fallback.toString();
  if (!/^(?:0|[1-9][0-9]*)$/.test(text)) {
    throw new Error(`${name} must be a canonical integer`);
  }
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(`${name} is outside its allowed range`);
  }
  return value;
}

function readPem(
  source: NodeJS.ProcessEnv,
  name: string,
  label: "CERTIFICATE"
): Buffer {
  const value = required(source, name, 256 * 1024);
  if (
    !value.startsWith(`-----BEGIN ${label}-----\n`) ||
    !value.endsWith(`\n-----END ${label}-----`)
  ) {
    throw new Error(`${name} is not a canonical PEM ${label}`);
  }
  return Buffer.from(value, "utf8");
}

function readPrivateKeyPem(
  source: NodeJS.ProcessEnv,
  name: string
): Buffer {
  const value = required(source, name, 256 * 1024);
  if (
    !/^-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----\n/.test(value) ||
    !/\n-----END (?:ENCRYPTED )?PRIVATE KEY-----$/.test(value)
  ) {
    throw new Error(`${name} is not a canonical PEM private key`);
  }
  return Buffer.from(value, "utf8");
}

function readCanonicalBase64Secret(
  source: NodeJS.ProcessEnv,
  name: string,
  expectedBytes: number
): Buffer {
  const value = required(source, name, 4096);
  if (
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      value
    )
  ) {
    throw new Error(`${name} must use canonical base64`);
  }
  const decoded = Buffer.from(value, "base64");
  if (
    decoded.length !== expectedBytes ||
    decoded.toString("base64") !== value
  ) {
    decoded.fill(0);
    throw new Error(`${name} must decode to ${expectedBytes} bytes`);
  }
  return decoded;
}

function verifyKeyPair(
  certificate: Buffer,
  privateKey: Buffer,
  name: string
): void {
  try {
    const certificatePublic = new crypto.X509Certificate(certificate).publicKey;
    const privatePublic = crypto.createPublicKey(privateKey);
    const left = certificatePublic.export({ format: "der", type: "spki" });
    const right = privatePublic.export({ format: "der", type: "spki" });
    try {
      if (!Buffer.from(left).equals(Buffer.from(right))) {
        throw new Error(`${name} certificate and private key do not match`);
      }
    } finally {
      Buffer.from(left).fill(0);
      Buffer.from(right).fill(0);
    }
  } catch (error) {
    if (error instanceof Error && error.message.includes("do not match")) {
      throw error;
    }
    throw new Error(`${name} key material is invalid`);
  }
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
    throw new Error("TRUST_SERVICE_REDIS_URL is invalid");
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
      "Production trust-service Redis requires TLS, DNS identity, a dedicated ACL user, and a strong password"
    );
  }
}

function parseFingerprints(value: string): ReadonlySet<string> {
  const entries = value.split(",").map((entry) =>
    entry.trim().toLowerCase().replaceAll(":", "")
  );
  const unique = new Set(entries);
  if (
    entries.length < 1 ||
    entries.length > 8 ||
    unique.size !== entries.length ||
    entries.some((entry) => !/^[a-f0-9]{64}$/.test(entry))
  ) {
    throw new Error(
      "TRUST_SERVICE_ALLOWED_CLIENT_CERT_SHA256 must contain 1-8 distinct fingerprints"
    );
  }
  return unique;
}

function isNonNilUuid(value: string): boolean {
  return (
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      value
    ) &&
    value.toLowerCase() !== "00000000-0000-0000-0000-000000000000"
  );
}
