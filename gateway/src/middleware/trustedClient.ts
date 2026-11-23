import crypto from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import {
  env,
  normalizeTrustedClientFingerprint,
  trustedClientFingerprints
} from "../config/env.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";

export function trustedClientGuard(securityEvents: SecurityEventService) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (env.TRUSTED_CLIENT_MODE === "off") {
      next();
      return;
    }

    const rawFingerprint =
      (req.header(env.TRUSTED_CLIENT_FINGERPRINT_HEADER) ?? "").trim();
    const fingerprint =
      normalizeTrustedClientFingerprint(rawFingerprint);
    const verified = (req.header(env.TRUSTED_CLIENT_VERIFIED_HEADER) ?? "").trim().toUpperCase();
    const proxySecret = req.header(env.TRUSTED_CLIENT_PROXY_SECRET_HEADER) ?? "";
    const hasClient = rawFingerprint.length > 0;

    if (!hasClient && env.TRUSTED_CLIENT_MODE === "optional") {
      next();
      return;
    }

    const isValid =
      hasClient &&
      fingerprint !== null &&
      verified === "SUCCESS" &&
      secretMatches(proxySecret, env.TRUSTED_CLIENT_PROXY_SECRET) &&
      trustedClientFingerprints.has(fingerprint);

    if (!isValid) {
      securityEvents.recordFromRequest(req, {
        type: "trusted_client_rejected",
        code: hasClient ? "trusted_client_invalid" : "trusted_client_required",
        message: "Trusted client verification failed."
      });
      res.status(403).json({
        success: false,
        error: "Trusted client verification failed.",
        code: hasClient ? "trusted_client_invalid" : "trusted_client_required"
      });
      return;
    }

    next();
  };
}

function secretMatches(received: string, expected: string): boolean {
  if (!received || !expected) {
    return false;
  }
  const receivedBuffer = Buffer.from(received, "utf8");
  const expectedBuffer = Buffer.from(expected, "utf8");
  try {
    return receivedBuffer.length === expectedBuffer.length &&
      crypto.timingSafeEqual(receivedBuffer, expectedBuffer);
  } finally {
    receivedBuffer.fill(0);
    expectedBuffer.fill(0);
  }
}
