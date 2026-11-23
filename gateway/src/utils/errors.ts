import type { ErrorRequestHandler, Request, Response } from "express";
import { ZodError } from "zod";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import { V2SigningUnavailableError } from "./dependencyErrors.js";
import { RedisCommandTimeoutError } from "./redis.js";

export class AppError extends Error {
  constructor(
    public statusCode: number,
    public publicMessage: string,
    public publicCode?: string,
    message?: string,
    public auditMetadata?: Record<string, string | number | boolean | null>,
  ) {
    super(message ?? publicMessage);
  }
}

export function authFailed(
  publicCode = "auth_failed",
  auditMetadata?: Record<string, string | number | boolean | null>,
): AppError {
  return new AppError(
    403,
    "Invalid license or session.",
    publicCode,
    undefined,
    auditMetadata,
  );
}

export { getClientIp } from "./clientIp.js";

export const notFoundHandler = (_req: Request, res: Response) => {
  res.status(404).json({ success: false, error: "Not found." });
};

export function createErrorHandler(securityEvents: SecurityEventService): ErrorRequestHandler {
  return (error, req, res, _next) => {
  if (isJsonParseError(error)) {
    securityEvents.recordFromRequest(req, {
      type: "payload_rejected",
      severity: "warning",
      code: "invalid_json",
      message: "Request rejected because its JSON body was invalid.",
      statusCode: 400,
    });
    res.status(400).json({
      success: false,
      error: "Invalid JSON body.",
      code: "invalid_json"
    });
    return;
  }

  if (isPayloadTooLargeError(error)) {
    securityEvents.recordFromRequest(req, {
      type: "payload_rejected",
      severity: "warning",
      code: "request_too_large",
      message: "Request rejected because its body exceeded the gateway limit.",
      statusCode: 413,
    });
    res.status(413).json({
      success: false,
      error: "Request body too large.",
      code: "request_too_large"
    });
    return;
  }

  if (isUnsupportedBodyEncodingError(error)) {
    securityEvents.recordFromRequest(req, {
      type: "payload_rejected",
      severity: "warning",
      code: "unsupported_content_encoding",
      message: "Compressed or unsupported request bodies are not accepted.",
      statusCode: 415,
    });
    res.status(415).json({
      success: false,
      error: "Unsupported request encoding.",
      code: "unsupported_content_encoding"
    });
    return;
  }

  if (isMalformedBodyTransportError(error)) {
    securityEvents.recordFromRequest(req, {
      type: "payload_rejected",
      severity: "warning",
      code: "invalid_request_body",
      message: "The request body transport was malformed.",
      statusCode: 400,
    });
    res.status(400).json({
      success: false,
      error: "Invalid request body.",
      code: "invalid_request_body"
    });
    return;
  }

  if (error instanceof RedisCommandTimeoutError) {
    securityEvents.recordFromRequest(req, {
      type: "server_error",
      severity: "critical",
      code: "dependency_unavailable",
      message: "A required gateway dependency did not respond in time.",
      statusCode: 503
    });
    res.status(503).json({
      success: false,
      error: "Service temporarily unavailable.",
      code: "dependency_unavailable"
    });
    return;
  }

  if (error instanceof V2SigningUnavailableError) {
    securityEvents.recordFromRequest(req, {
      type: "server_error",
      severity: "critical",
      code: "v2_signing_unavailable",
      message: "The required V2 signing service was unavailable.",
      statusCode: 503
    });
    res.status(503).json({
      success: false,
      error: "Service temporarily unavailable.",
      code: "network_error"
    });
    return;
  }

  if (error instanceof ZodError) {
    securityEvents.recordFromRequest(req, {
      type: "payload_rejected",
      code: "invalid_request",
      message: "Request rejected by gateway schema validation.",
      statusCode: 400,
    });
    res.status(400).json({
      success: false,
      error: "Invalid request.",
      code: "invalid_request"
    });
    return;
  }

  if (error instanceof AppError) {
    securityEvents.recordFromRequest(req, {
      type: "payload_rejected",
      severity: error.statusCode >= 500 ? "critical" : "warning",
      code: error.publicCode ?? "request_rejected",
      message: error.publicMessage,
      hardwareId:
        typeof req.body?.hardware_id === "string"
          ? req.body.hardware_id
          : undefined,
      gpuHardwareId:
        typeof req.body?.gpu_hardware_id === "string"
          ? req.body.gpu_hardware_id
          : undefined,
      loaderVersion:
        typeof req.body?.loader_version === "string"
          ? req.body.loader_version
          : undefined,
      licenseCode:
        typeof req.body?.license === "string"
          ? req.body.license
          : undefined,
      statusCode: error.statusCode,
      metadata: error.auditMetadata
    });
    res.status(error.statusCode).json({
      success: false,
      error: error.publicMessage,
      ...(error.publicCode ? { code: error.publicCode } : {})
    });
    return;
  }

  console.error("Unhandled gateway error", error instanceof Error ? error.message : error);
  securityEvents.recordFromRequest(req, {
    type: "server_error",
    severity: "critical",
    code: "unhandled_error",
    message: "The gateway encountered an unhandled server error.",
    statusCode: 500,
  });
  res.status(500).json({ success: false, error: "Internal server error." });
  };
}

function isJsonParseError(error: unknown): error is SyntaxError & { status?: number; type?: string } {
  return (
    error instanceof SyntaxError &&
    typeof (error as { status?: unknown }).status === "number" &&
    (error as { type?: unknown }).type === "entity.parse.failed"
  );
}

function isPayloadTooLargeError(error: unknown): error is Error & { status?: number; type?: string } {
  return (
    error instanceof Error &&
    (error as { status?: unknown }).status === 413 &&
    (error as { type?: unknown }).type === "entity.too.large"
  );
}

function isUnsupportedBodyEncodingError(
  error: unknown
): error is Error & { status?: number; type?: string } {
  return (
    error instanceof Error &&
    (error as { status?: unknown }).status === 415 &&
    ["encoding.unsupported", "charset.unsupported"].includes(
      String((error as { type?: unknown }).type ?? "")
    )
  );
}

function isMalformedBodyTransportError(
  error: unknown
): error is Error & { status?: number; type?: string } {
  return (
    error instanceof Error &&
    (error as { status?: unknown }).status === 400 &&
    ["request.aborted", "request.size.invalid"].includes(
      String((error as { type?: unknown }).type ?? "")
    )
  );
}
