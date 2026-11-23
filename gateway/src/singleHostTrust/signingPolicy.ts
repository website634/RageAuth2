import crypto, { type KeyObject } from "node:crypto";
import { parseStrictUtf8Json } from "../utils/strictJson.js";

const MESSAGE_PREFIX = "rageauth-v2";
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const HEX_64 = /^[0-9a-f]{64}$/;
const TOKEN = /^[A-Za-z0-9._:-]{1,512}$/;
const SIGNABLE_FIELDS: Readonly<Record<string, readonly string[]>> = {
  signing_health: [
    "expires_at",
    "issued_at",
    "key_id",
    "nonce",
    "type",
    "version"
  ],
  login_challenge: [
    "application_id",
    "challenge_id",
    "client_nonce",
    "client_public_key",
    "device_key_id",
    "expires_at",
    "issued_at",
    "key_id",
    "loader_version",
    "preauth_server_public_key",
    "type",
    "version"
  ],
  login_grant: [
    "application_id",
    "challenge_id",
    "client_nonce",
    "client_public_key",
    "device_key_id",
    "device_snapshot_digest",
    "expires_at",
    "gpu_hardware_id",
    "hardware_id",
    "issued_at",
    "key_id",
    "loader_version",
    "server_public_key",
    "session",
    "session_binding",
    "type",
    "version"
  ],
  artifact_manifest: [
    "application_id",
    "artifact_id",
    "artifact_sha256",
    "artifact_size",
    "chunk_size",
    "download_token_hash",
    "expires_at",
    "issued_at",
    "key_id",
    "session_binding",
    "type",
    "version"
  ],
  context_file_manifest: [
    "application_id",
    "expires_at",
    "file_id",
    "file_name",
    "file_sha256",
    "file_size",
    "issued_at",
    "key_id",
    "mime_type",
    "session_binding",
    "type",
    "version"
  ],
  loader_status: [
    "application_id",
    "expires_at",
    "issued_at",
    "key_id",
    "message",
    "revision",
    "status",
    "title",
    "type",
    "updated_at",
    "version"
  ],
  maintenance_restart: [
    "action",
    "application_id",
    "command_expires_at",
    "command_id",
    "countdown_seconds",
    "device_key_id",
    "expires_at",
    "force_apps_closed",
    "gpu_hardware_id",
    "hardware_id",
    "issued_at",
    "key_id",
    "loader_version",
    "message",
    "requires_user_confirmation",
    "session_binding",
    "title",
    "type",
    "user_id",
    "version"
  ],
  error_response: [
    "application_id",
    "code",
    "error",
    "expires_at",
    "issued_at",
    "key_id",
    "message",
    "method",
    "path",
    "request_body_sha256",
    "request_nonce",
    "status_code",
    "title",
    "type",
    "version"
  ]
};

export function signV2Message(input: {
  encodedMessage: string;
  keyId: string;
  applicationId: string;
  privateKey: KeyObject;
  now?: number;
}): Buffer {
  if (
    input.encodedMessage.length < 32 ||
    input.encodedMessage.length > 32 * 1024 ||
    !BASE64URL.test(input.encodedMessage)
  ) {
    throw new Error("Signing input encoding is invalid");
  }
  const message = Buffer.from(input.encodedMessage, "base64url");
  if (message.toString("base64url") !== input.encodedMessage) {
    message.fill(0);
    throw new Error("Signing input is not canonical base64url");
  }
  try {
    validateSigningInput(
      message,
      input.keyId,
      input.applicationId,
      input.now ?? Math.floor(Date.now() / 1000)
    );
    return crypto.sign(null, message, input.privateKey);
  } finally {
    message.fill(0);
  }
}

function validateSigningInput(
  message: Buffer,
  keyId: string,
  applicationId: string,
  now: number
): void {
  const text = message.toString("utf8");
  if (Buffer.from(text, "utf8").length !== message.length) {
    throw new Error("Signing input is not canonical UTF-8");
  }
  const parts = text.split("\n");
  if (
    parts.length !== 3 ||
    parts[0] !== MESSAGE_PREFIX ||
    parts[1] !== keyId ||
    !parts[2] ||
    !BASE64URL.test(parts[2])
  ) {
    throw new Error("Signing input framing is invalid");
  }

  const payloadBytes = Buffer.from(parts[2], "base64url");
  try {
    if (payloadBytes.toString("base64url") !== parts[2]) {
      throw new Error("Signed payload is not canonical base64url");
    }
    const payload = parseStrictUtf8Json(payloadBytes);
    if (!isRecord(payload)) {
      throw new Error("Signed payload must be an object");
    }
    const canonical = Buffer.from(JSON.stringify(payload), "utf8");
    try {
      if (!canonical.equals(payloadBytes)) {
        throw new Error("Signed payload must use canonical compact JSON");
      }
    } finally {
      canonical.fill(0);
    }
    validatePayload(payload, keyId, applicationId, now);
  } finally {
    payloadBytes.fill(0);
  }
}

function validatePayload(
  payload: Record<string, unknown>,
  keyId: string,
  applicationId: string,
  now: number
): void {
  const type = payload.type;
  if (typeof type !== "string" || !(type in SIGNABLE_FIELDS)) {
    throw new Error("Signed payload type is not allowed");
  }
  requireExactFields(payload, SIGNABLE_FIELDS[type]!);
  if (
    payload.version !== 2 ||
    payload.key_id !== keyId ||
    !isSafeTimestamp(payload.issued_at) ||
    !isSafeTimestamp(payload.expires_at)
  ) {
    throw new Error("Signed payload envelope is invalid");
  }
  const issuedAt = payload.issued_at;
  const expiresAt = payload.expires_at;
  if (
    issuedAt < now - 60 ||
    issuedAt > now + 5 ||
    expiresAt <= issuedAt ||
    expiresAt > issuedAt + 600 ||
    expiresAt <= now
  ) {
    throw new Error("Signed payload validity window is invalid");
  }

  if (type === "signing_health") {
    requireText(payload.nonce, /^[A-Za-z0-9_-]{32}$/, 32);
    return;
  }
  if (payload.application_id !== applicationId) {
    throw new Error("Signed payload application is not allowed");
  }

  switch (type) {
    case "login_challenge":
      requireText(payload.challenge_id, /^[A-Za-z0-9_-]{32}$/, 32);
      requireBase64Url32(payload.client_nonce);
      requireBase64Url32(payload.client_public_key);
      requireBase64Url32(payload.preauth_server_public_key);
      requireText(payload.device_key_id, HEX_64, 64);
      requireLoaderVersion(payload.loader_version);
      break;
    case "login_grant":
      if (payload.challenge_id !== "rotation") {
        requireText(payload.challenge_id, /^[A-Za-z0-9_-]{32}$/, 32);
      }
      requireBase64Url32(payload.client_nonce);
      requireBase64Url32(payload.client_public_key);
      requireBase64Url32(payload.server_public_key);
      requireText(payload.device_key_id, HEX_64, 64);
      requireText(payload.device_snapshot_digest, /^dev2_[0-9a-f]{64}$/, 69);
      requireText(payload.hardware_id, /^hw2_[0-9a-f]{64}$/, 68);
      requireText(payload.gpu_hardware_id, /^gpu2_[0-9a-f]{64}$/, 69);
      requireText(payload.session_binding, HEX_64, 64);
      requireText(payload.session, /^[A-Za-z0-9_-]{32,256}$/, 256);
      requireLoaderVersion(payload.loader_version);
      break;
    case "artifact_manifest":
      requireText(payload.artifact_id, /^[A-Za-z0-9._-]{1,128}$/, 128);
      requireText(payload.artifact_sha256, HEX_64, 64);
      requireText(payload.download_token_hash, HEX_64, 64);
      requireText(payload.session_binding, HEX_64, 64);
      requireInteger(payload.artifact_size, 1, 1024 * 1024 * 1024);
      requireInteger(payload.chunk_size, 4096, 1024 * 1024);
      break;
    case "context_file_manifest":
      requireText(
        payload.file_id,
        /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
        36
      );
      requireDisplayText(payload.file_name, 1, 255);
      requireDisplayText(payload.mime_type, 1, 255);
      requireText(payload.file_sha256, HEX_64, 64);
      requireText(payload.session_binding, HEX_64, 64);
      requireInteger(payload.file_size, 1, 64 * 1024 * 1024);
      break;
    case "loader_status":
      if (payload.status !== "online" && payload.status !== "update") {
        throw new Error("Loader-status value is invalid");
      }
      requireDisplayText(payload.title, 1, 120);
      requireDisplayText(payload.message, 0, 2000);
      requireText(payload.revision, TOKEN, 160);
      requireIsoTimestamp(payload.updated_at);
      break;
    case "maintenance_restart":
      if (
        payload.action !== "restart" ||
        payload.requires_user_confirmation !== true ||
        payload.force_apps_closed !== false
      ) {
        throw new Error("Maintenance action exceeds the signing policy");
      }
      requireText(payload.command_id, TOKEN, 160);
      requireText(payload.user_id, TOKEN, 160);
      requireText(payload.session_binding, HEX_64, 64);
      requireText(payload.device_key_id, HEX_64, 64);
      requireText(payload.hardware_id, /^hw2_[0-9a-f]{64}$/, 68);
      requireText(payload.gpu_hardware_id, /^gpu2_[0-9a-f]{64}$/, 69);
      requireLoaderVersion(payload.loader_version);
      requireDisplayText(payload.title, 1, 120);
      requireDisplayText(payload.message, 1, 2000);
      requireInteger(payload.countdown_seconds, 5, 300);
      requireInteger(payload.command_expires_at, now + 1, now + 600);
      break;
    case "error_response":
      requireText(payload.method, /^(?:GET|POST|DELETE)$/, 6);
      requireText(payload.path, /^\/[A-Za-z0-9_./:-]{1,499}$/, 500);
      requireInteger(payload.status_code, 400, 599);
      requireText(payload.request_body_sha256, HEX_64, 64);
      requireOptionalText(payload.request_nonce, /^[A-Za-z0-9_-]{1,128}$/, 128);
      requireOptionalText(payload.code, /^[a-z0-9_]{1,120}$/, 120);
      requireDisplayText(payload.error, 1, 500);
      requireDisplayText(payload.title, 0, 120);
      requireDisplayText(payload.message, 0, 2000);
      break;
    default:
      throw new Error("Signed payload type is not implemented");
  }
}

function requireExactFields(
  value: Record<string, unknown>,
  expected: readonly string[]
): void {
  const actual = Object.keys(value).sort();
  if (
    actual.length !== expected.length ||
    !actual.every((key, index) => key === expected[index])
  ) {
    throw new Error("Signed payload fields are invalid");
  }
}

function requireBase64Url32(value: unknown): void {
  requireText(value, /^[A-Za-z0-9_-]{43}$/, 43);
  const decoded = Buffer.from(value as string, "base64url");
  try {
    if (decoded.length !== 32 || decoded.toString("base64url") !== value) {
      throw new Error("Signed payload key material is invalid");
    }
  } finally {
    decoded.fill(0);
  }
}

function requireLoaderVersion(value: unknown): void {
  requireText(value, /^[0-9A-Za-z._-]{1,32}$/, 32);
}

function requireText(
  value: unknown,
  pattern: RegExp,
  maximum: number
): void {
  if (
    typeof value !== "string" ||
    value.length > maximum ||
    !pattern.test(value)
  ) {
    throw new Error("Signed payload text field is invalid");
  }
}

function requireOptionalText(
  value: unknown,
  pattern: RegExp,
  maximum: number
): void {
  if (value === "") {
    return;
  }
  requireText(value, pattern, maximum);
}

function requireDisplayText(
  value: unknown,
  minimum: number,
  maximum: number
): void {
  if (
    typeof value !== "string" ||
    value.length < minimum ||
    value.length > maximum ||
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    throw new Error("Signed payload display text is invalid");
  }
}

function requireInteger(
  value: unknown,
  minimum: number,
  maximum: number
): void {
  if (!Number.isSafeInteger(value) || (value as number) < minimum || (value as number) > maximum) {
    throw new Error("Signed payload integer field is invalid");
  }
}

function requireIsoTimestamp(value: unknown): void {
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) ||
    !Number.isFinite(Date.parse(value))
  ) {
    throw new Error("Signed payload timestamp is invalid");
  }
}

function isSafeTimestamp(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= 1_700_000_000;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}
