import type { NextFunction, Request, Response } from "express";
import { env } from "../config/env.js";
import type { V2ProtocolService } from "../services/v2Protocol.service.js";
import { sha256Hex } from "../utils/crypto.js";

const SESSION_NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;

export function v2SignedErrorResponses(
  protocolService: V2ProtocolService
) {
  return (req: Request, res: Response, next: NextFunction) => {
    const originalJson = res.json.bind(res);
    res.json = ((body: unknown) => {
      if (
        !req.path.startsWith("/v2/") ||
        res.statusCode < 400 ||
        res.getHeader("x-session-payload") === "encrypted-v2" ||
        !body ||
        typeof body !== "object" ||
        Array.isArray(body)
      ) {
        return originalJson(body);
      }

      const record = body as Record<string, unknown>;
      const issuedAt = Math.floor(Date.now() / 1000);
      const requestNonce = req.header("x-session-nonce") ?? "";
      const proofRequest = {
        application_id: env.V2_APPLICATION_ID,
        method: req.method.toUpperCase(),
        path: req.originalUrl.split("?")[0] ?? req.originalUrl,
        status_code: res.statusCode,
        request_body_sha256:
          req.bodySha256 && /^[0-9a-f]{64}$/.test(req.bodySha256)
            ? req.bodySha256
            : sha256Hex(""),
        request_nonce: SESSION_NONCE_PATTERN.test(requestNonce)
          ? requestNonce
          : "",
        code: stringField(record.code, 160),
        error: stringField(record.error, 1_000),
        title: stringField(record.title, 500),
        message: stringField(record.message, 1_000),
        issued_at: issuedAt,
        expires_at: issuedAt + 30
      };
      void protocolService.signErrorResponse(proofRequest).then(
        (proof) => {
          if (!res.headersSent) {
            originalJson({
              ...record,
              error_proof: proof
            });
          }
        },
        () => {
          if (!res.headersSent) {
            res.status(503);
            originalJson({
              success: false,
              error: "The signed response service is unavailable.",
              code: "v2_signing_unavailable"
            });
          }
        }
      );
      return res;
    }) as Response["json"];
    next();
  };
}

function stringField(value: unknown, maxLength: number): string {
  return typeof value === "string" ? value.slice(0, maxLength) : "";
}
