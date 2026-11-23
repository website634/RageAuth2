import type { RequestHandler } from "express";
import { env } from "../config/env.js";
import type { SecurityEventSeverity } from "../types/securityEvent.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";

export function operationalRequestAudit(
  securityEvents: SecurityEventService,
): RequestHandler {
  return (req, res, next) => {
    if (
      !env.OPERATIONAL_AUDIT_ENABLED ||
      !env.OPERATIONAL_AUDIT_REQUESTS ||
      (
        !env.OPERATIONAL_AUDIT_INCLUDE_HEALTH_CHECKS &&
        ["/health", "/health/live", "/health/ready"].includes(req.path)
      )
    ) {
      next();
      return;
    }

    securityEvents.recordOperationalFromRequest(req, {
      type: "http_request_started",
      severity: "info",
      code: "http_request_started",
      message: "A loader gateway HTTP request started.",
      metadata: {
        request_content_length: safeContentLength(
          req.header("content-length"),
        ),
      },
    });

    let recorded = false;
    const recordCompletion = (disconnected: boolean) => {
      if (recorded) return;
      recorded = true;
      const statusCode = disconnected ? 499 : res.statusCode;
      securityEvents.recordOperationalFromRequest(req, {
        type: disconnected
          ? "http_request_failed"
          : "http_request_completed",
        severity: severityForStatus(statusCode),
        code: disconnected ? "client_disconnected" : `http_${statusCode}`,
        message: disconnected
          ? "A loader gateway client disconnected before the response completed."
          : "A loader gateway HTTP request completed.",
        statusCode,
        metadata: {
          response_content_length: safeContentLength(
            res.getHeader("content-length"),
          ),
        },
      });
    };

    res.once("finish", () => recordCompletion(false));
    res.once("close", () => recordCompletion(!res.writableEnded));
    next();
  };
}

function severityForStatus(statusCode: number): SecurityEventSeverity {
  if (statusCode >= 500) return "critical";
  if (statusCode >= 400) return "warning";
  return "info";
}

function safeContentLength(value: string | number | string[] | undefined): number | null {
  if (Array.isArray(value)) return null;
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed >= 0 && parsed <= 1_000_000_000
    ? parsed
    : null;
}
