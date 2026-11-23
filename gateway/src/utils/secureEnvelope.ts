import crypto from "node:crypto";
import type { Request, Response } from "express";
import { env } from "../config/env.js";
import type { SessionService } from "../services/session.service.js";
import type { StoredSession } from "../types/session.js";
import { AppError } from "./errors.js";
import { parseStrictUtf8Json } from "./strictJson.js";

type EncryptedEnvelope = {
  enc: "v1" | "v2";
  alg: "aes-256-gcm";
  iv: string;
  ciphertext: string;
  tag: string;
};

const ENCRYPTED_PAYLOAD_HEADER_V1 = "encrypted-v1";
const ENCRYPTED_PAYLOAD_HEADER_V2 = "encrypted-v2";
const REQUEST_INFO_V1 = "rageauth-loader-gateway/request/v1";
const RESPONSE_INFO_V1 = "rageauth-loader-gateway/response/v1";
const REQUEST_INFO_V2 = "rageauth-loader-gateway/request/v2";
const RESPONSE_INFO_V2 = "rageauth-loader-gateway/response/v2";
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const IV_ENCODED_LENGTH = 16;
const TAG_ENCODED_LENGTH = 22;
const MAX_CIPHERTEXT_ENCODED_LENGTH = 512 * 1024;
const PADDING_BUCKETS = [
  512,
  1024,
  2048,
  4096,
  8192,
  16 * 1024,
  32 * 1024,
  64 * 1024,
  128 * 1024,
  192 * 1024,
  256 * 1024
] as const;
const MAX_PADDING_LENGTH = 256 * 1024;
const MIN_PADDING_LENGTH = 16;
const MAX_LARGE_PROTECTED_PAYLOAD_BYTES =
  Math.ceil((env.V2_CONTEXT_FILE_MAX_BYTES * 4) / 3) + 128 * 1024;

export function decryptSessionRequestBody(input: {
  req: Request;
  sessionService: SessionService;
  session: StoredSession;
  rawToken: string;
}): unknown {
  const payloadHeader = input.req.header("x-session-payload") ?? "";
  const protocolVersion = input.session.protocolVersion === 2 ? 2 : 1;
  const expectedHeader = protocolVersion === 2
    ? ENCRYPTED_PAYLOAD_HEADER_V2
    : ENCRYPTED_PAYLOAD_HEADER_V1;
  if (payloadHeader !== expectedHeader) {
    if (env.REQUIRE_ENCRYPTED_SESSION_PAYLOADS) {
      throw new AppError(401, "Invalid license or session.", "session_payload_missing");
    }
    return input.req.body;
  }

  const proofKey = input.sessionService.getSessionProofKey(input.session);
  const requestNonce = requestNonceForEnvelope(input.req, protocolVersion);
  const aad = sessionEnvelopeAad(
    input.req,
    input.rawToken,
    "request",
    protocolVersion,
    requestNonce,
    undefined
  );
  let plaintext: Buffer | null = null;
  try {
    plaintext = decryptEnvelope({
      envelope: input.req.body,
      proofKey,
      rawToken: input.rawToken,
      info: protocolVersion === 2 ? REQUEST_INFO_V2 : REQUEST_INFO_V1,
      aad,
      envelopeVersion: protocolVersion
    });
    try {
      const parsed = parseStrictUtf8Json(plaintext);
      return protocolVersion === 2
        ? unwrapPaddedPayload(parsed, requestNonce)
        : parsed;
    } catch {
      throw new AppError(400, "Invalid encrypted request body.", "session_payload_invalid");
    }
  } finally {
    plaintext?.fill(0);
    proofKey.fill(0);
  }
}

export function sendEncryptedSessionJson(input: {
  req: Request;
  res: Response;
  sessionService: SessionService;
  session: StoredSession;
  rawToken: string;
  body: unknown;
  statusCode?: number;
}) {
  const proofKey = input.sessionService.getSessionProofKey(input.session);
  const protocolVersion = input.session.protocolVersion === 2 ? 2 : 1;
  const requestNonce = requestNonceForEnvelope(input.req, protocolVersion);
  const statusCode = input.statusCode ?? 200;
  if (
    !Number.isSafeInteger(statusCode) ||
    statusCode < 100 ||
    statusCode > 599
  ) {
    proofKey.fill(0);
    throw new Error("Invalid encrypted response status");
  }
  const aad = sessionEnvelopeAad(
    input.req,
    input.rawToken,
    "response",
    protocolVersion,
    requestNonce,
    statusCode
  );
  let envelope: EncryptedEnvelope;
  let plaintext: Buffer | null = null;
  try {
    plaintext = protocolVersion === 2
      ? serializePaddedPayload(input.body, requestNonce)
      : Buffer.from(JSON.stringify(input.body), "utf8");
    envelope = encryptEnvelope({
      plaintext,
      proofKey,
      rawToken: input.rawToken,
      info: protocolVersion === 2 ? RESPONSE_INFO_V2 : RESPONSE_INFO_V1,
      aad,
      envelopeVersion: protocolVersion
    });
  } finally {
    plaintext?.fill(0);
    proofKey.fill(0);
  }

  input.res.setHeader(
    "x-session-payload",
    protocolVersion === 2
      ? ENCRYPTED_PAYLOAD_HEADER_V2
      : ENCRYPTED_PAYLOAD_HEADER_V1
  );
  input.res.status(statusCode).json(envelope);
}

function encryptEnvelope(input: {
  plaintext: Buffer;
  proofKey: Buffer;
  rawToken: string;
  info: string;
  aad: string;
  envelopeVersion: 1 | 2;
}): EncryptedEnvelope {
  const key = deriveEnvelopeKey(input.proofKey, input.rawToken, input.info);
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from(input.aad, "utf8");
  let ciphertext: Buffer | null = null;
  let tag: Buffer | null = null;
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(aad);
    ciphertext = Buffer.concat([
      cipher.update(input.plaintext),
      cipher.final()
    ]);
    tag = cipher.getAuthTag();
    return {
      enc: input.envelopeVersion === 2 ? "v2" : "v1",
      alg: "aes-256-gcm",
      iv: iv.toString("base64url"),
      ciphertext: ciphertext.toString("base64url"),
      tag: tag.toString("base64url")
    };
  } finally {
    key.fill(0);
    iv.fill(0);
    aad.fill(0);
    ciphertext?.fill(0);
    tag?.fill(0);
  }
}

function decryptEnvelope(input: {
  envelope: unknown;
  proofKey: Buffer;
  rawToken: string;
  info: string;
  aad: string;
  envelopeVersion: 1 | 2;
}): Buffer {
  if (!isEncryptedEnvelope(input.envelope, input.envelopeVersion)) {
    throw new AppError(401, "Invalid license or session.", "session_payload_invalid");
  }

  try {
    const key = deriveEnvelopeKey(input.proofKey, input.rawToken, input.info);
    const iv = decodeCanonicalBase64Url(input.envelope.iv, 12);
    const tag = decodeCanonicalBase64Url(input.envelope.tag, 16);
    const ciphertext = decodeCanonicalBase64Url(
      input.envelope.ciphertext,
      undefined
    );
    const aad = Buffer.from(input.aad, "utf8");
    try {
      const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        key,
        iv
      );
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      return Buffer.concat([
        decipher.update(ciphertext),
        decipher.final()
      ]);
    } finally {
      key.fill(0);
      iv.fill(0);
      tag.fill(0);
      ciphertext.fill(0);
      aad.fill(0);
    }
  } catch (error) {
    if (error instanceof AppError) {
      throw error;
    }
    throw new AppError(401, "Invalid license or session.", "session_payload_invalid");
  }
}

function deriveEnvelopeKey(proofKey: Buffer, rawToken: string, info: string): Buffer {
  const inputKey = Buffer.from(proofKey);
  const salt = Buffer.from(rawToken, "utf8");
  const context = Buffer.from(info, "utf8");
  try {
    return Buffer.from(
      crypto.hkdfSync(
        "sha256",
        inputKey,
        salt,
        context,
        32
      )
    );
  } finally {
    inputKey.fill(0);
    salt.fill(0);
    context.fill(0);
  }
}

function sessionEnvelopeAad(
  req: Request,
  rawToken: string,
  direction: "request" | "response",
  protocolVersion: 1 | 2,
  requestNonce: string,
  responseStatus: number | undefined
): string {
  const fields = [
    direction,
    req.method.toUpperCase(),
    req.originalUrl.split("?")[0],
    rawToken
  ];
  if (protocolVersion === 2) {
    fields.push(requestNonce);
    if (direction === "response") {
      if (
        responseStatus === undefined ||
        !Number.isSafeInteger(responseStatus) ||
        responseStatus < 100 ||
        responseStatus > 599
      ) {
        throw new Error("Invalid encrypted response status");
      }
      fields.push(responseStatus.toString());
    }
  }
  return fields.join("\n");
}

function isEncryptedEnvelope(
  value: unknown,
  expectedVersion: 1 | 2
): value is EncryptedEnvelope {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const candidate = value as Partial<EncryptedEnvelope>;
  return (
    Object.keys(candidate).sort().join(",") ===
      "alg,ciphertext,enc,iv,tag" &&
    candidate.enc === (expectedVersion === 2 ? "v2" : "v1") &&
    candidate.alg === "aes-256-gcm" &&
    isCanonicalBase64Url(
      candidate.iv,
      IV_ENCODED_LENGTH,
      IV_ENCODED_LENGTH,
      12
    ) &&
    isCanonicalBase64Url(
      candidate.ciphertext,
      1,
      MAX_CIPHERTEXT_ENCODED_LENGTH,
      undefined
    ) &&
    isCanonicalBase64Url(
      candidate.tag,
      TAG_ENCODED_LENGTH,
      TAG_ENCODED_LENGTH,
      16
    )
  );
}

function isCanonicalBase64Url(
  value: unknown,
  minLength: number,
  maxLength: number,
  expectedBytes: number | undefined
): value is string {
  if (
    typeof value !== "string" ||
    value.length < minLength ||
    value.length > maxLength ||
    !BASE64URL_PATTERN.test(value)
  ) {
    return false;
  }
  let decoded: Buffer | null = null;
  try {
    decoded = Buffer.from(value, "base64url");
    return (
      (expectedBytes === undefined || decoded.length === expectedBytes) &&
      decoded.toString("base64url") === value
    );
  } finally {
    decoded?.fill(0);
  }
}

function decodeCanonicalBase64Url(
  value: string,
  expectedBytes: number | undefined
): Buffer {
  const decoded = Buffer.from(value, "base64url");
  if (
    (expectedBytes !== undefined && decoded.length !== expectedBytes) ||
    decoded.toString("base64url") !== value
  ) {
    decoded.fill(0);
    throw new AppError(
      401,
      "Invalid license or session.",
      "session_payload_invalid"
    );
  }
  return decoded;
}

function requestNonceForEnvelope(
  req: Request,
  protocolVersion: 1 | 2
): string {
  if (protocolVersion === 1) {
    return "";
  }
  const nonce = req.header("x-session-nonce") ?? "";
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(nonce)) {
    throw new AppError(
      401,
      "Invalid license or session.",
      "session_signature_missing"
    );
  }
  return nonce;
}

function serializePaddedPayload(payload: unknown, requestNonce: string): Buffer {
  const base = JSON.stringify({
    version: 2,
    request_nonce: requestNonce,
    payload,
    padding: ""
  });
  const baseLength = Buffer.byteLength(base, "utf8");
  const eligible = PADDING_BUCKETS.filter(
    (bucket) => bucket >= baseLength + MIN_PADDING_LENGTH
  );
  let paddingLength: number;
  if (eligible.length === 0) {
    if (baseLength > MAX_LARGE_PROTECTED_PAYLOAD_BYTES) {
      throw new AppError(
        500,
        "Unable to encode the protected response.",
        "session_payload_too_large"
      );
    }
    paddingLength = crypto.randomInt(MIN_PADDING_LENGTH, 4097);
  } else {
    const candidateCount = Math.min(2, eligible.length);
    const bucket = eligible[crypto.randomInt(candidateCount)];
    if (bucket === undefined) {
      throw new Error("Unable to select a session padding bucket");
    }
    const targetLength = Math.min(
      MAX_PADDING_LENGTH,
      bucket + crypto.randomInt(0, 65)
    );
    paddingLength = Math.max(
      MIN_PADDING_LENGTH,
      targetLength - baseLength
    );
  }
  const randomPadding = crypto.randomBytes(Math.ceil(paddingLength * 0.75) + 1);
  try {
    const padding = randomPadding
      .toString("base64url")
      .slice(0, paddingLength);
    return Buffer.from(JSON.stringify({
      version: 2,
      request_nonce: requestNonce,
      payload,
      padding
    }), "utf8");
  } finally {
    randomPadding.fill(0);
  }
}

function unwrapPaddedPayload(
  value: unknown,
  requestNonce: string
): unknown {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid padded payload");
  }
  const candidate = value as {
    version?: unknown;
    request_nonce?: unknown;
    payload?: unknown;
    padding?: unknown;
  };
  const keys = Object.keys(candidate).sort();
  if (
    keys.join(",") !== "padding,payload,request_nonce,version" ||
    candidate.version !== 2 ||
    candidate.request_nonce !== requestNonce ||
    typeof candidate.padding !== "string" ||
    candidate.padding.length < MIN_PADDING_LENGTH ||
    candidate.padding.length > MAX_PADDING_LENGTH ||
    !BASE64URL_PATTERN.test(candidate.padding) ||
    !Object.prototype.hasOwnProperty.call(candidate, "payload")
  ) {
    throw new Error("Invalid padded payload");
  }
  return candidate.payload;
}

function isBase64Url(value: unknown, minLength: number, maxLength: number): value is string {
  return (
    typeof value === "string" &&
    value.length >= minLength &&
    value.length <= maxLength &&
    BASE64URL_PATTERN.test(value)
  );
}
