import type { ErrorRequestHandler, Request, Response } from "express";
import { ZodError } from "zod";

export class AppError extends Error {
  constructor(
    public statusCode: number,
    public publicMessage: string,
    public publicCode?: string,
    message?: string
  ) {
    super(message ?? publicMessage);
  }
}

export function authFailed(publicCode = "auth_failed"): AppError {
  return new AppError(403, "Invalid license or session.", publicCode);
}

export function getClientIp(req: Request): string {
  const forwardedFor = req.header("x-forwarded-for");
  if (forwardedFor) {
    return forwardedFor.split(",", 1)[0].trim();
  }
  return req.ip || req.socket.remoteAddress || "unknown";
}

export const notFoundHandler = (_req: Request, res: Response) => {
  res.status(404).json({ success: false, error: "Not found." });
};

export const errorHandler: ErrorRequestHandler = (error, _req, res, _next) => {
  if (isJsonParseError(error)) {
    res.status(400).json({
      success: false,
      error: "Invalid JSON body.",
      code: "invalid_json"
    });
    return;
  }

  if (isPayloadTooLargeError(error)) {
    res.status(413).json({
      success: false,
      error: "Request body too large.",
      code: "request_too_large"
    });
    return;
  }

  if (error instanceof ZodError) {
    res.status(400).json({
      success: false,
      error: "Invalid request.",
      issues: error.issues.map((issue) => ({
        path: issue.path.join("."),
        message: issue.message
      }))
    });
    return;
  }

  if (error instanceof AppError) {
    res.status(error.statusCode).json({
      success: false,
      error: error.publicMessage,
      ...(error.publicCode ? { code: error.publicCode } : {})
    });
    return;
  }

  console.error("Unhandled gateway error", error instanceof Error ? error.message : error);
  res.status(500).json({ success: false, error: "Internal server error." });
};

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
