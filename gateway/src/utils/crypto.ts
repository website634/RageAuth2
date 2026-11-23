import crypto from "node:crypto";
import { env, sessionEncryptionKey } from "../config/env.js";

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

const BASE64URL_ALPHABET = Buffer.from(
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
  "ascii"
);

export function encodeBase64UrlBuffer(value: Buffer): Buffer {
  const fullGroups = Math.floor(value.length / 3);
  const remainder = value.length % 3;
  const output = Buffer.allocUnsafe(
    fullGroups * 4 + (remainder === 0 ? 0 : remainder + 1)
  );
  let inputOffset = 0;
  let outputOffset = 0;

  while (inputOffset + 3 <= value.length) {
    const first = value[inputOffset]!;
    const second = value[inputOffset + 1]!;
    const third = value[inputOffset + 2]!;
    output[outputOffset] = BASE64URL_ALPHABET[first >>> 2]!;
    output[outputOffset + 1] =
      BASE64URL_ALPHABET[((first & 0x03) << 4) | (second >>> 4)]!;
    output[outputOffset + 2] =
      BASE64URL_ALPHABET[((second & 0x0f) << 2) | (third >>> 6)]!;
    output[outputOffset + 3] = BASE64URL_ALPHABET[third & 0x3f]!;
    inputOffset += 3;
    outputOffset += 4;
  }

  if (remainder === 1) {
    const first = value[inputOffset]!;
    output[outputOffset] = BASE64URL_ALPHABET[first >>> 2]!;
    output[outputOffset + 1] =
      BASE64URL_ALPHABET[(first & 0x03) << 4]!;
  } else if (remainder === 2) {
    const first = value[inputOffset]!;
    const second = value[inputOffset + 1]!;
    output[outputOffset] = BASE64URL_ALPHABET[first >>> 2]!;
    output[outputOffset + 1] =
      BASE64URL_ALPHABET[((first & 0x03) << 4) | (second >>> 4)]!;
    output[outputOffset + 2] =
      BASE64URL_ALPHABET[(second & 0x0f) << 2]!;
  }

  return output;
}

export function hashSecret(value: string): string {
  return crypto
    .createHmac("sha256", env.BACKEND_SESSION_SECRET)
    .update(value, "utf8")
    .digest("hex");
}

export function hashMonitorValue(value: string): string {
  return crypto
    .createHmac("sha256", env.LOG_MONITOR_HASH_KEY || env.BACKEND_SESSION_SECRET)
    .update(value, "utf8")
    .digest("hex");
}

export function hashHwid(hardwareId: string): string {
  return hashSecret(`hwid:${hardwareId}`);
}

export function encryptString(value: string, aad: string): string {
  const plaintext = Buffer.from(value, "utf8");
  try {
    return encryptBuffer(plaintext, aad);
  } finally {
    plaintext.fill(0);
  }
}

export function encryptBuffer(value: Buffer, aad: string): string {
  const iv = crypto.randomBytes(12);
  const key = sessionEncryptionKey();
  const aadBuffer = Buffer.from(aad, "utf8");
  let encrypted: Buffer | null = null;
  let tag: Buffer | null = null;
  let packed: Buffer | null = null;
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(aadBuffer);
    encrypted = Buffer.concat([
      cipher.update(value),
      cipher.final()
    ]);
    tag = cipher.getAuthTag();
    packed = Buffer.concat([iv, tag, encrypted]);
    return `v2.${packed.toString("base64url")}`;
  } finally {
    key.fill(0);
    iv.fill(0);
    aadBuffer.fill(0);
    encrypted?.fill(0);
    tag?.fill(0);
    packed?.fill(0);
  }
}

export function decryptString(value: string, aad: string): string {
  const plaintext = decryptBuffer(value, aad);
  try {
    return plaintext.toString("utf8");
  } finally {
    plaintext.fill(0);
  }
}

export function decryptBuffer(value: string, aad: string): Buffer {
  if (!/^v2\.[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Encrypted value has an invalid format");
  }
  const encoded = value.slice(3);
  const raw = Buffer.from(encoded, "base64url");
  if (
    raw.length < 29 ||
    raw.toString("base64url") !== encoded
  ) {
    raw.fill(0);
    throw new Error("Encrypted value has an invalid format");
  }
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const encrypted = raw.subarray(28);
  const key = sessionEncryptionKey();
  const aadBuffer = Buffer.from(aad, "utf8");
  let plaintext: Buffer | null = null;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(aadBuffer);
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([
      decipher.update(encrypted),
      decipher.final()
    ]);
    const result = plaintext;
    plaintext = null;
    return result;
  } finally {
    key.fill(0);
    aadBuffer.fill(0);
    plaintext?.fill(0);
    raw.fill(0);
  }
}

export function sealJson(context: string, payload: unknown): string {
  const canonicalPayload = canonicalizeJson(payload);
  const serialized = JSON.stringify(canonicalPayload);
  return JSON.stringify({
    version: 1,
    payload: canonicalPayload,
    mac: hashSecret(`record-integrity:${context}:${serialized}`)
  });
}

export function openSealedJson<T>(
  context: string,
  value: string
): T | null {
  try {
    const envelope = JSON.parse(value) as {
      version?: unknown;
      payload?: unknown;
      mac?: unknown;
    };
    if (
      !envelope ||
      typeof envelope !== "object" ||
      Array.isArray(envelope) ||
      Object.keys(envelope).sort().join(",") !== "mac,payload,version" ||
      envelope.version !== 1 ||
      typeof envelope.mac !== "string" ||
      !/^[0-9a-f]{64}$/.test(envelope.mac) ||
      envelope.payload === undefined
    ) {
      return null;
    }
    const actualBuffer = Buffer.from(envelope.mac, "hex");
    const expectedBuffer = crypto
      .createHmac("sha256", env.BACKEND_SESSION_SECRET)
      .update(
        `record-integrity:${context}:${JSON.stringify(envelope.payload)}`,
        "utf8"
      )
      .digest();
    try {
      if (!crypto.timingSafeEqual(actualBuffer, expectedBuffer)) {
        return null;
      }
      return envelope.payload as T;
    } finally {
      actualBuffer.fill(0);
      expectedBuffer.fill(0);
    }
  } catch {
    return null;
  }
}

function canonicalizeJson(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeJson);
  }
  if (value && typeof value === "object") {
    if (value instanceof Date) {
      return value.toISOString();
    }
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .filter(([, child]) => child !== undefined)
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
        .map(([key, child]) => [key, canonicalizeJson(child)])
    );
  }
  return value;
}

export function sha256Hex(value: string | Buffer): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

export function hmacSha256Base64Url(key: Buffer, value: string): string {
  return crypto.createHmac("sha256", key).update(value, "utf8").digest("base64url");
}

export function timingSafeEqualHex(
  left: string,
  right: string
): boolean {
  if (
    !/^[0-9a-f]{64}$/.test(left) ||
    !/^[0-9a-f]{64}$/.test(right)
  ) {
    return false;
  }
  const leftBuffer = Buffer.from(left, "hex");
  const rightBuffer = Buffer.from(right, "hex");
  try {
    return crypto.timingSafeEqual(leftBuffer, rightBuffer);
  } finally {
    leftBuffer.fill(0);
    rightBuffer.fill(0);
  }
}
