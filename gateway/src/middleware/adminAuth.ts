import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import { env, loaderGatewayAdminSigningKey } from "../config/env.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService } from "../services/session.service.js";
import { sha256Hex } from "../utils/crypto.js";
import { signedRequestNonceTtlSeconds } from "../utils/requestFreshness.js";

const SIGNATURE_PREFIX = "v1,hmac-sha256,";
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const SIGNATURE_PATTERN = /^v1,hmac-sha256,[A-Za-z0-9_-]{43}$/;
const TIMESTAMP_PATTERN = /^(?:0|[1-9][0-9]{0,12})$/;

export function adminAuthentication(
  sessionService: SessionService,
  securityEvents: SecurityEventService
) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const rawBody = req.rawBody ?? Buffer.alloc(0);
    const bodyHash = sha256Hex(rawBody);
    rawBody.fill(0);
    req.rawBody = undefined;
    const providedKey = req.header("x-admin-api-key") ?? "";
    if (!isValidAdminKey(providedKey)) {
      rejectAdminRequest(req, res, securityEvents, "admin_key_invalid");
      return;
    }

    if (!env.REQUIRE_SIGNED_ADMIN_REQUESTS) {
      next();
      return;
    }

    const timestampHeader = req.header("x-admin-timestamp") ?? "";
    const nonce = req.header("x-admin-nonce") ?? "";
    const signature = req.header("x-admin-signature") ?? "";
    const timestamp = Number(timestampHeader);
    if (
      !TIMESTAMP_PATTERN.test(timestampHeader) ||
      !Number.isSafeInteger(timestamp) ||
      !NONCE_PATTERN.test(nonce) ||
      !SIGNATURE_PATTERN.test(signature)
    ) {
      rejectAdminRequest(req, res, securityEvents, "admin_signature_missing");
      return;
    }

    const now = Math.floor(Date.now() / 1000);
    if (Math.abs(now - timestamp) > env.ADMIN_SIGNATURE_WINDOW_SECONDS) {
      rejectAdminRequest(req, res, securityEvents, "admin_signature_stale");
      return;
    }

    const canonical = [
      req.method.toUpperCase(),
      req.originalUrl,
      bodyHash,
      timestampHeader,
      nonce
    ].join("\n");
    const signingKey = loaderGatewayAdminSigningKey();
    let expected: string;
    try {
      expected = `${SIGNATURE_PREFIX}${crypto
        .createHmac("sha256", signingKey)
        .update(canonical, "utf8")
        .digest("base64url")}`;
    } finally {
      signingKey.fill(0);
    }
    if (!timingSafeEqual(signature, expected)) {
      rejectAdminRequest(req, res, securityEvents, "admin_signature_invalid");
      return;
    }

    const consumed = await sessionService.consumeAdminNonce(
      nonce,
      signedRequestNonceTtlSeconds(env.ADMIN_SIGNATURE_WINDOW_SECONDS)
    );
    if (!consumed) {
      rejectAdminRequest(req, res, securityEvents, "admin_nonce_replayed");
      return;
    }

    req.adminBodySha256 = bodyHash;
    req.adminAuthenticationTimestamp = timestampHeader;
    req.adminAuthenticationNonce = nonce;
    next();
  };
}

function isValidAdminKey(providedKey: string): boolean {
  if (
    env.LOADER_GATEWAY_ADMIN_KEY.length < 32 ||
    providedKey.length < 32
  ) {
    return false;
  }
  return timingSafeEqual(providedKey, env.LOADER_GATEWAY_ADMIN_KEY);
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

function rejectAdminRequest(
  req: Request,
  res: Response,
  securityEvents: SecurityEventService,
  code: string
): void {
  securityEvents.recordFromRequest(req, {
    type: "admin_rejected",
    code,
    message: "Loader gateway admin authentication failed."
  });
  res.status(401).json({
    success: false,
    error: "Unauthorized.",
    code
  });
}
