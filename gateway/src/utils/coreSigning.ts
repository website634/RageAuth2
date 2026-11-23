import crypto from "node:crypto";

const CORE_SIGNATURE_PATTERN = /^v1,hmac-sha256,[A-Za-z0-9_-]{43}$/;
const CORE_TIMESTAMP_PATTERN = /^[0-9]{1,13}$/;
const CORE_NONCE_PATTERN = /^[A-Za-z0-9_-]{22}$/;
const SIGNED_HEADER_NAMES = new Set([
  "content-type",
  "accept",
  "host",
  "x-api-key",
  "x-api-secret",
  "x-api-username",
  "x-api-password",
  "x-api-license-code",
  "x-hardware-id",
  "x-gpu-hardware-id",
  "x-rageauth-client-ip",
  "x-request-id",
  "authorization"
]);

export type CoreRequestSignatureContext = {
  signature: string;
  timestamp: string;
  nonce: string;
};

export function sha256Hex(value: string | Buffer): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

export function createCoreRequestSignature(input: {
  method: string;
  url: URL;
  headers: Readonly<Record<string, string>>;
  body: string | Buffer;
  key: Buffer;
  timestamp?: string;
  nonce?: string;
}): CoreRequestSignatureContext {
  const timestamp = input.timestamp ?? Math.floor(Date.now() / 1000).toString();
  const nonce = input.nonce ?? crypto.randomBytes(16).toString("base64url");
  if (!isCoreTimestamp(timestamp) || !CORE_NONCE_PATTERN.test(nonce)) {
    throw new Error("Core request signature metadata is invalid");
  }
  const canonical = canonicalCoreRequest({
    method: input.method,
    url: input.url,
    headers: input.headers,
    bodyHash: sha256Hex(input.body),
    timestamp,
    nonce
  });
  return {
    signature: signCanonical(input.key, canonical),
    timestamp,
    nonce
  };
}

export function verifyCoreRequestSignature(input: {
  method: string;
  url: URL;
  headers: Readonly<Record<string, string>>;
  body: string | Buffer;
  key: Buffer;
  signature: string;
  timestamp: string;
  nonce: string;
}): boolean {
  if (
    !isCoreSignature(input.signature) ||
    !isCoreTimestamp(input.timestamp) ||
    !CORE_NONCE_PATTERN.test(input.nonce)
  ) {
    return false;
  }
  const canonical = canonicalCoreRequest({
    method: input.method,
    url: input.url,
    headers: input.headers,
    bodyHash: sha256Hex(input.body),
    timestamp: input.timestamp,
    nonce: input.nonce
  });
  return timingSafeTextEqual(
    input.signature,
    signCanonical(input.key, canonical)
  );
}

export function createCoreResponseSignature(input: {
  status: number;
  bodyHash: string;
  requestSignature: CoreRequestSignatureContext | null;
  responseTimestamp: string;
  key: Buffer;
}): string {
  if (
    !Number.isInteger(input.status) ||
    input.status < 100 ||
    input.status > 599 ||
    !/^[a-f0-9]{64}$/.test(input.bodyHash) ||
    !isCoreTimestamp(input.responseTimestamp)
  ) {
    throw new Error("Core response signature metadata is invalid");
  }
  return signCanonical(
    input.key,
    canonicalCoreResponse({
      status: input.status,
      bodyHash: input.bodyHash,
      requestSignature: input.requestSignature,
      responseTimestamp: input.responseTimestamp
    })
  );
}

export function verifyCoreResponseSignature(input: {
  status: number;
  bodyHash: string;
  requestSignature: CoreRequestSignatureContext | null;
  responseTimestamp: string;
  signature: string;
  key: Buffer;
}): boolean {
  if (!isCoreSignature(input.signature) || !isCoreTimestamp(input.responseTimestamp)) {
    return false;
  }
  let expected: string;
  try {
    expected = createCoreResponseSignature(input);
  } catch {
    return false;
  }
  return timingSafeTextEqual(input.signature, expected);
}

export function isCoreSignature(value: string): boolean {
  return CORE_SIGNATURE_PATTERN.test(value);
}

export function isCoreTimestamp(value: string): boolean {
  if (!CORE_TIMESTAMP_PATTERN.test(value)) {
    return false;
  }
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed >= 0;
}

export function canonicalCoreRequest(input: {
  method: string;
  url: URL;
  headers: Readonly<Record<string, string>>;
  bodyHash: string;
  timestamp: string;
  nonce: string;
}): string {
  const sortedHeaders = Object.entries(input.headers)
    .map(([key, value]) => [key.toLowerCase(), value] as const)
    .filter(([key]) => SIGNED_HEADER_NAMES.has(key))
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, value]) => `${key}:${value}`)
    .join("\n");
  const queryString = [...input.url.searchParams.entries()]
    .sort(([leftKey, leftValue], [rightKey, rightValue]) => {
      const keyOrder = leftKey.localeCompare(rightKey);
      return keyOrder === 0
        ? leftValue.localeCompare(rightValue)
        : keyOrder;
    })
    .map(
      ([key, value]) =>
        `${encodeURIComponent(key)}=${encodeURIComponent(value)}`
    )
    .join("&");
  return [
    input.method.toUpperCase(),
    encodeURI(input.url.pathname),
    queryString,
    sortedHeaders,
    input.bodyHash,
    input.timestamp,
    input.nonce
  ].join("\n");
}

export function canonicalCoreResponse(input: {
  status: number;
  bodyHash: string;
  requestSignature: CoreRequestSignatureContext | null;
  responseTimestamp: string;
}): string {
  return input.requestSignature
    ? [
        input.status.toString(),
        input.bodyHash,
        input.requestSignature.signature,
        input.requestSignature.timestamp,
        input.requestSignature.nonce,
        input.responseTimestamp
      ].join("\n")
    : [
        input.status.toString(),
        input.bodyHash,
        input.responseTimestamp
      ].join("\n");
}

function signCanonical(key: Buffer, canonical: string): string {
  if (key.length !== 32) {
    throw new Error("Core signing key must contain exactly 32 bytes");
  }
  return `v1,hmac-sha256,${crypto
    .createHmac("sha256", key)
    .update(canonical, "utf8")
    .digest("base64url")}`;
}

function timingSafeTextEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left, "utf8");
  const rightBuffer = Buffer.from(right, "utf8");
  try {
    return (
      leftBuffer.length === rightBuffer.length &&
      crypto.timingSafeEqual(leftBuffer, rightBuffer)
    );
  } finally {
    leftBuffer.fill(0);
    rightBuffer.fill(0);
  }
}
