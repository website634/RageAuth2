import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import { env } from "../config/env.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService } from "../services/session.service.js";
import { signedRequestNonceTtlSeconds } from "../utils/requestFreshness.js";

const SIGNATURE_PREFIX = "v1,ed25519,";
const SIGNATURE_PATTERN = /^v1,ed25519,[A-Za-z0-9_-]{86}$/;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const TIMESTAMP_PATTERN = /^(?:0|[1-9][0-9]{0,12})$/;

export function requireAdminDualControl(
  sessionService: SessionService,
  securityEvents: SecurityEventService,
  purpose = "privileged_admin_action"
) {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (!env.REQUIRE_DUAL_CONTROL_ADMIN_ACTIONS) {
      next();
      return;
    }

    const approvalTimestamp = req.header("x-admin-approval-timestamp") ?? "";
    const approvalNonce = req.header("x-admin-approval-nonce") ?? "";
    const approvalSignature = req.header("x-admin-approval-signature") ?? "";
    const timestamp = Number(approvalTimestamp);
    if (
      !req.adminBodySha256 ||
      !req.adminAuthenticationTimestamp ||
      !req.adminAuthenticationNonce ||
      !TIMESTAMP_PATTERN.test(approvalTimestamp) ||
      !Number.isSafeInteger(timestamp) ||
      !NONCE_PATTERN.test(approvalNonce) ||
      !SIGNATURE_PATTERN.test(approvalSignature)
    ) {
      reject(req, res, securityEvents, "admin_approval_missing", purpose);
      return;
    }

    const now = Math.floor(Date.now() / 1000);
    if (Math.abs(now - timestamp) > env.ADMIN_SIGNATURE_WINDOW_SECONDS) {
      reject(req, res, securityEvents, "admin_approval_stale", purpose);
      return;
    }

    const canonical = Buffer.from([
      "rageauth-admin-dual-control/v1",
      req.method.toUpperCase(),
      req.originalUrl,
      req.adminBodySha256,
      req.adminAuthenticationTimestamp,
      req.adminAuthenticationNonce,
      approvalTimestamp,
      approvalNonce
    ].join("\n"), "utf8");
    let signature: Buffer | null = null;
    try {
      signature = Buffer.from(
        approvalSignature.slice(SIGNATURE_PREFIX.length),
        "base64url"
      );
      const publicKey = crypto.createPublicKey({
        key: {
          kty: "OKP",
          crv: "Ed25519",
          x: env.LOADER_GATEWAY_ADMIN_APPROVAL_PUBLIC_KEY_B64URL
        },
        format: "jwk"
      });
      if (
        signature.length !== 64 ||
        signature.toString("base64url") !==
          approvalSignature.slice(SIGNATURE_PREFIX.length) ||
        !crypto.verify(null, canonical, publicKey, signature)
      ) {
        reject(req, res, securityEvents, "admin_approval_invalid", purpose);
        return;
      }
    } catch {
      reject(req, res, securityEvents, "admin_approval_invalid", purpose);
      return;
    } finally {
      canonical.fill(0);
      signature?.fill(0);
    }

    const consumed = await sessionService.consumeAdminNonce(
      `approval_${approvalNonce}`,
      signedRequestNonceTtlSeconds(env.ADMIN_SIGNATURE_WINDOW_SECONDS)
    );
    if (!consumed) {
      reject(req, res, securityEvents, "admin_approval_replayed", purpose);
      return;
    }

    securityEvents.recordFromRequest(req, {
      type: "admin_action",
      severity: "info",
      code: "admin_dual_control_approved",
      message: "A privileged administrator action received independent approval.",
      metadata: {
        approval_purpose: purpose,
        approval_nonce_hash: crypto
          .createHash("sha256")
          .update(approvalNonce, "utf8")
          .digest("hex")
          .slice(0, 16)
      }
    });
    next();
  };
}

function reject(
  req: Request,
  res: Response,
  securityEvents: SecurityEventService,
  code: string,
  purpose: string
): void {
  securityEvents.recordFromRequest(req, {
    type: "admin_rejected",
    severity: "warning",
    code,
    message: "Independent approval for a privileged admin action failed.",
    statusCode: 403,
    metadata: {
      approval_purpose: purpose
    }
  });
  res.status(403).json({
    success: false,
    error: "Independent administrator approval is required.",
    code
  });
}
