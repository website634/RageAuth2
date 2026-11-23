import crypto from "node:crypto";
import type { Request } from "express";
import { env } from "../config/env.js";
import type { SessionService } from "../services/session.service.js";
import type { StoredSession } from "../types/session.js";
import { sha256Hex } from "../utils/crypto.js";
import { signedRequestNonceTtlSeconds } from "../utils/requestFreshness.js";

const SIGNATURE_PREFIX = "v1,hmac-sha256,";
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const TIMESTAMP_PATTERN = /^(?:0|[1-9][0-9]{0,12})$/;

export type SessionProofFailure =
  | "session_signature_missing"
  | "session_signature_stale"
  | "session_signature_invalid"
  | "session_nonce_replayed";

export async function verifySessionProof(input: {
  req: Request;
  sessionService: SessionService;
  session: StoredSession;
  rawToken: string;
}): Promise<{ ok: true } | { ok: false; failure: SessionProofFailure }> {
  const signature = input.req.header("x-session-signature") ?? "";
  const timestampHeader = input.req.header("x-session-timestamp") ?? "";
  const nonce = input.req.header("x-session-nonce") ?? "";
  const rawBody = input.req.rawBody ?? Buffer.alloc(0);
  const bodyHash = sha256Hex(rawBody);
  rawBody.fill(0);
  input.req.rawBody = undefined;

  if (
    !signature ||
    !TIMESTAMP_PATTERN.test(timestampHeader) ||
    !nonce ||
    !NONCE_PATTERN.test(nonce)
  ) {
    return { ok: false, failure: "session_signature_missing" };
  }

  const timestamp = Number(timestampHeader);
  if (!Number.isSafeInteger(timestamp)) {
    return { ok: false, failure: "session_signature_missing" };
  }

  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - timestamp) > env.SESSION_PROOF_WINDOW_SECONDS) {
    return { ok: false, failure: "session_signature_stale" };
  }

  const proofKey = input.sessionService.getSessionProofKey(input.session);
  let signatureValid = false;
  try {
    const hmac = crypto.createHmac("sha256", proofKey);
    const requestPath =
      input.req.originalUrl.split("?")[0] ?? input.req.originalUrl;
    const fields = [
      input.req.method.toUpperCase(),
      requestPath,
      bodyHash,
      timestampHeader,
      nonce,
      input.rawToken
    ];
    hmac.update(fields.join("\n"), "utf8");
    const expected = `${SIGNATURE_PREFIX}${hmac.digest("base64url")}`;
    signatureValid = timingSafeEqual(signature, expected);
  } finally {
    proofKey.fill(0);
  }

  if (!signatureValid) {
    return { ok: false, failure: "session_signature_invalid" };
  }

  const consumed = await input.sessionService.consumeNonce({
    session: input.session,
    nonce,
    ttlSeconds: signedRequestNonceTtlSeconds(env.SESSION_PROOF_WINDOW_SECONDS)
  });
  if (!consumed) {
    return { ok: false, failure: "session_nonce_replayed" };
  }

  return { ok: true };
}

export function sessionProofFailureCode(failure: SessionProofFailure): string {
  switch (failure) {
    case "session_signature_missing":
      return "session_signature_missing";
    case "session_signature_stale":
      return "session_signature_stale";
    case "session_nonce_replayed":
      return "session_nonce_replayed";
    case "session_signature_invalid":
    default:
      return "session_signature_invalid";
  }
}

function timingSafeEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left, "utf8");
  const rightBuffer = Buffer.from(right, "utf8");
  try {
    if (leftBuffer.length !== rightBuffer.length) {
      return false;
    }
    return crypto.timingSafeEqual(leftBuffer, rightBuffer);
  } finally {
    leftBuffer.fill(0);
    rightBuffer.fill(0);
  }
}
