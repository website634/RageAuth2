import crypto from "node:crypto";
import { AppError } from "./errors.js";
import { parseStrictUtf8Json } from "./strictJson.js";

export type PreAuthEnvelope = {
  enc: "v2-preauth";
  alg: "aes-256-gcm";
  iv: string;
  ciphertext: string;
  tag: string;
};

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const IV_ENCODED_LENGTH = 16;
const TAG_ENCODED_LENGTH = 22;
const MAX_CIPHERTEXT_ENCODED_LENGTH = 1_100_000;
const MIN_PADDING_LENGTH = 32;
const MAX_PADDING_LENGTH = 768 * 1024;
const PADDING_BUCKETS = [
  4 * 1024,
  8 * 1024,
  16 * 1024,
  32 * 1024,
  64 * 1024,
  128 * 1024,
  256 * 1024,
  512 * 1024,
  768 * 1024
] as const;

export function encryptPreAuthJson(input: {
  payload: unknown;
  key: Buffer;
  challenge: string;
  challengeId: string;
  direction: "request" | "response";
  statusCode?: number;
}): PreAuthEnvelope {
  assertPreAuthKey(input.key);
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from(
    preAuthAad(input.direction, input.challenge, input.statusCode),
    "utf8"
  );
  let plaintext: Buffer | null = null;
  let ciphertext: Buffer | null = null;
  let tag: Buffer | null = null;
  try {
    plaintext = serializePaddedPayload(input.payload, input.challengeId);
    const cipher = crypto.createCipheriv("aes-256-gcm", input.key, iv);
    cipher.setAAD(aad);
    ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    tag = cipher.getAuthTag();
    return {
      enc: "v2-preauth",
      alg: "aes-256-gcm",
      iv: iv.toString("base64url"),
      ciphertext: ciphertext.toString("base64url"),
      tag: tag.toString("base64url")
    };
  } finally {
    iv.fill(0);
    aad.fill(0);
    plaintext?.fill(0);
    ciphertext?.fill(0);
    tag?.fill(0);
  }
}

export function decryptPreAuthJson(input: {
  envelope: unknown;
  key: Buffer;
  challenge: string;
  challengeId: string;
  direction: "request" | "response";
  statusCode?: number;
}): unknown {
  assertPreAuthKey(input.key);
  if (!isPreAuthEnvelope(input.envelope)) {
    throw invalidPreAuthPayload();
  }

  const iv = decodeCanonicalBase64Url(input.envelope.iv, 12);
  const ciphertext = decodeCanonicalBase64Url(
    input.envelope.ciphertext,
    undefined
  );
  const tag = decodeCanonicalBase64Url(input.envelope.tag, 16);
  const aad = Buffer.from(
    preAuthAad(input.direction, input.challenge, input.statusCode),
    "utf8"
  );
  let plaintext: Buffer | null = null;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", input.key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([
      decipher.update(ciphertext),
      decipher.final()
    ]);
    const parsed = parseStrictUtf8Json(plaintext);
    return unwrapPaddedPayload(parsed, input.challengeId);
  } catch (error) {
    if (error instanceof AppError) {
      throw error;
    }
    throw invalidPreAuthPayload();
  } finally {
    iv.fill(0);
    ciphertext.fill(0);
    tag.fill(0);
    aad.fill(0);
    plaintext?.fill(0);
  }
}

export function isPreAuthEnvelope(value: unknown): value is PreAuthEnvelope {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const candidate = value as Partial<PreAuthEnvelope>;
  return (
    Object.keys(candidate).sort().join(",") ===
      "alg,ciphertext,enc,iv,tag" &&
    candidate.enc === "v2-preauth" &&
    candidate.alg === "aes-256-gcm" &&
    isBase64Url(candidate.iv, IV_ENCODED_LENGTH, IV_ENCODED_LENGTH) &&
    isBase64Url(
      candidate.ciphertext,
      1,
      MAX_CIPHERTEXT_ENCODED_LENGTH
    ) &&
    isBase64Url(candidate.tag, TAG_ENCODED_LENGTH, TAG_ENCODED_LENGTH)
  );
}

function serializePaddedPayload(
  payload: unknown,
  challengeId: string
): Buffer {
  const base = JSON.stringify({
    version: 2,
    challenge_id: challengeId,
    payload,
    padding: ""
  });
  const baseLength = Buffer.byteLength(base, "utf8");
  const eligible = PADDING_BUCKETS.filter(
    (bucket) => bucket >= baseLength + MIN_PADDING_LENGTH
  );
  if (eligible.length === 0) {
    throw new AppError(
      413,
      "Encrypted login payload is too large.",
      "preauth_payload_too_large"
    );
  }

  const candidateCount = Math.min(2, eligible.length);
  const bucket = eligible[crypto.randomInt(candidateCount)];
  if (bucket === undefined) {
    throw new Error("Unable to select a pre-authentication padding bucket");
  }
  const targetLength = Math.min(
    MAX_PADDING_LENGTH,
    bucket + crypto.randomInt(0, 65)
  );
  const paddingLength = Math.max(
    MIN_PADDING_LENGTH,
    targetLength - baseLength
  );
  const randomPadding = crypto.randomBytes(
    Math.ceil(paddingLength * 0.75) + 1
  );
  try {
    const padding = randomPadding
      .toString("base64url")
      .slice(0, paddingLength);
    return Buffer.from(JSON.stringify({
      version: 2,
      challenge_id: challengeId,
      payload,
      padding
    }), "utf8");
  } finally {
    randomPadding.fill(0);
  }
}

function unwrapPaddedPayload(
  value: unknown,
  challengeId: string
): unknown {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw invalidPreAuthPayload();
  }
  const candidate = value as {
    version?: unknown;
    challenge_id?: unknown;
    payload?: unknown;
    padding?: unknown;
  };
  if (
    Object.keys(candidate).sort().join(",") !==
      "challenge_id,padding,payload,version" ||
    candidate.version !== 2 ||
    candidate.challenge_id !== challengeId ||
    typeof candidate.padding !== "string" ||
    candidate.padding.length < MIN_PADDING_LENGTH ||
    candidate.padding.length > MAX_PADDING_LENGTH ||
    !BASE64URL_PATTERN.test(candidate.padding) ||
    !Object.prototype.hasOwnProperty.call(candidate, "payload")
  ) {
    throw invalidPreAuthPayload();
  }
  return candidate.payload;
}

function preAuthAad(
  direction: "request" | "response",
  challenge: string,
  statusCode: number | undefined
): string {
  const fields = [
    "rageauth-v2/preauth-envelope/v1",
    direction,
    "POST",
    "/v2/auth/login",
    challenge
  ];
  if (direction === "response") {
    if (
      statusCode === undefined ||
      !Number.isSafeInteger(statusCode) ||
      statusCode < 100 ||
      statusCode > 599
    ) {
      throw new Error("Invalid pre-authentication response status");
    }
    fields.push(statusCode.toString());
  }
  return fields.join("\n");
}

function assertPreAuthKey(key: Buffer): void {
  if (key.length !== 32) {
    throw new Error("Invalid pre-authentication encryption key");
  }
}

function decodeCanonicalBase64Url(
  value: string,
  expectedBytes: number | undefined
): Buffer {
  if (!BASE64URL_PATTERN.test(value)) {
    throw invalidPreAuthPayload();
  }
  const decoded = Buffer.from(value, "base64url");
  if (
    (expectedBytes !== undefined && decoded.length !== expectedBytes) ||
    decoded.toString("base64url") !== value
  ) {
    decoded.fill(0);
    throw invalidPreAuthPayload();
  }
  return decoded;
}

function isBase64Url(
  value: unknown,
  minLength: number,
  maxLength: number
): value is string {
  return (
    typeof value === "string" &&
    value.length >= minLength &&
    value.length <= maxLength &&
    BASE64URL_PATTERN.test(value)
  );
}

function invalidPreAuthPayload(): AppError {
  return new AppError(
    401,
    "Invalid license or session.",
    "preauth_payload_invalid"
  );
}
