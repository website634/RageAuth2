import type { NextFunction, Request, Response } from "express";
import { env } from "../config/env.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService } from "../services/session.service.js";
import { AppError, getClientIp } from "../utils/errors.js";

export function globalIpRateLimit(
  sessionService: SessionService,
  securityEvents: SecurityEventService
) {
  return createRateLimit({
    sessionService,
    securityEvents,
    name: "global_ip",
    limit: env.GLOBAL_IP_RATE_LIMIT,
    message: "Too many requests.",
    subject: (req) => getClientIp(req),
    skip: (req) =>
      req.path === "/health/live" ||
      req.path === "/health" ||
      req.path === "/health/ready"
  });
}

export function loginIpRateLimit(
  sessionService: SessionService,
  securityEvents: SecurityEventService
) {
  return createRateLimit({
    sessionService,
    securityEvents,
    name: "login_ip",
    limit: env.LOGIN_IP_RATE_LIMIT,
    message: "Too many login attempts.",
    subject: (req) => getClientIp(req)
  });
}

export function loginChallengeRateLimit(
  sessionService: SessionService,
  securityEvents: SecurityEventService
) {
  return createRateLimit({
    sessionService,
    securityEvents,
    name: "v2_login_challenge",
    limit: env.V2_LOGIN_CHALLENGE_RATE_LIMIT,
    message: "Too many login challenge requests.",
    subject: (req) => getClientIp(req)
  });
}

export function loaderStatusRateLimit(
  sessionService: SessionService,
  securityEvents: SecurityEventService
) {
  return createRateLimit({
    sessionService,
    securityEvents,
    name: "loader_status",
    limit: env.LOADER_STATUS_RATE_LIMIT,
    message: "Too many loader status checks.",
    subject: (req) => getClientIp(req)
  });
}

export function sessionRateLimit(
  sessionService: SessionService,
  securityEvents: SecurityEventService
) {
  return createRateLimit({
    sessionService,
    securityEvents,
    name: "session",
    limit: env.SESSION_RATE_LIMIT,
    message: "Too many session requests.",
    subject: (req) => getClientIp(req)
  });
}

export function artifactRateLimit(
  sessionService: SessionService,
  securityEvents: SecurityEventService
) {
  return createRateLimit({
    sessionService,
    securityEvents,
    name: "artifact",
    limit: env.ARTIFACT_RATE_LIMIT,
    message: "Too many artifact requests.",
    subject: (req) => getClientIp(req)
  });
}

export function adminRateLimit(
  sessionService: SessionService,
  securityEvents: SecurityEventService
) {
  return createRateLimit({
    sessionService,
    securityEvents,
    name: "admin",
    limit: env.ADMIN_RATE_LIMIT,
    message: "Too many admin requests.",
    subject: (req) => getClientIp(req)
  });
}

export function loginHwidRateLimit(
  sessionService: SessionService,
  securityEvents: SecurityEventService,
  limit = env.LOGIN_HWID_RATE_LIMIT,
  windowMs = 60_000
) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const hardwareId = typeof req.body?.hardware_id === "string" ? req.body.hardware_id : "";
    const gpuHardwareId = typeof req.body?.gpu_hardware_id === "string" ? req.body.gpu_hardware_id : "";
    try {
      await enforceLoginHwidRateLimit({
        sessionService,
        securityEvents,
        req,
        res,
        hardwareId,
        gpuHardwareId,
        loaderVersion:
          typeof req.body?.loader_version === "string"
            ? req.body.loader_version
            : undefined,
        licenseCode:
          typeof req.body?.license === "string"
            ? req.body.license
            : undefined,
        limit,
        windowMs
      });
      next();
    } catch (error) {
      next(error);
    }
  };
}

export async function enforceLoginHwidRateLimit(input: {
  sessionService: SessionService;
  securityEvents: SecurityEventService;
  req: Request;
  res: Response;
  hardwareId: string;
  gpuHardwareId?: string;
  loaderVersion?: string;
  licenseCode?: string;
  limit?: number;
  windowMs?: number;
}): Promise<void> {
  const limit = input.limit ?? env.LOGIN_HWID_RATE_LIMIT;
  const windowMs = input.windowMs ?? 60_000;
  const gpuHardwareId = input.gpuHardwareId ?? "";
  if (
    !isBoundedIdentifier(input.hardwareId) ||
    (gpuHardwareId !== "" && !isBoundedIdentifier(gpuHardwareId))
  ) {
    return;
  }

  const subjects = [
    { bucket: "login_hwid", subject: input.hardwareId }
  ];
  if (gpuHardwareId) {
    subjects.push({
      bucket: "login_gpu_hwid",
      subject: gpuHardwareId
    });
  }
  const attempts = await Promise.all(
    subjects.map((subject) =>
      input.sessionService.incrementRateLimit({
        ...subject,
        windowMs
      })
    )
  );
  if (!attempts.some((attempt) => attempt.count > limit)) {
    return;
  }

  input.securityEvents.recordFromRequest(input.req, {
    type: "rate_limited",
    code: "rate_limited",
    message: "Login HWID rate limit exceeded.",
    hardwareId: input.hardwareId,
    gpuHardwareId: gpuHardwareId || undefined,
    loaderVersion: input.loaderVersion,
    licenseCode: input.licenseCode,
    statusCode: 429
  });
  applyRateLimitHeaders(
    input.res,
    limit,
    Math.max(...attempts.map((attempt) => attempt.count)),
    Math.max(...attempts.map((attempt) => attempt.resetAt))
  );
  throw new AppError(429, "Too many login attempts.", "rate_limited");
}

function isBoundedIdentifier(value: string): boolean {
  return value.length >= 1 && value.length <= 255;
}

function createRateLimit(input: {
  sessionService: SessionService;
  securityEvents: SecurityEventService;
  name: string;
  limit: number;
  message: string;
  subject: (req: Request) => string;
  skip?: (req: Request) => boolean;
}) {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      if (input.skip?.(req)) {
        next();
        return;
      }
      const result = await input.sessionService.incrementRateLimit({
        bucket: input.name,
        subject: input.subject(req),
        windowMs: 60_000
      });
      applyRateLimitHeaders(res, input.limit, result.count, result.resetAt);
      if (result.count <= input.limit) {
        next();
        return;
      }
      input.securityEvents.recordFromRequest(req, {
        type: "rate_limited",
        code: "rate_limited",
        message: `${input.name} rate limit exceeded.`,
        hardwareId: typeof req.body?.hardware_id === "string" ? req.body.hardware_id : undefined,
        gpuHardwareId: typeof req.body?.gpu_hardware_id === "string" ? req.body.gpu_hardware_id : undefined,
        loaderVersion: typeof req.body?.loader_version === "string" ? req.body.loader_version : undefined,
        licenseCode: typeof req.body?.license === "string" ? req.body.license : undefined,
        statusCode: 429
      });
      res.status(429).json({
        success: false,
        error: input.message,
        code: "rate_limited"
      });
    } catch (error) {
      next(error);
    }
  };
}

function applyRateLimitHeaders(
  res: Response,
  limit: number,
  count: number,
  resetAt: number
): void {
  res.setHeader("RateLimit-Limit", limit.toString());
  res.setHeader(
    "RateLimit-Remaining",
    Math.max(0, limit - count).toString()
  );
  res.setHeader(
    "RateLimit-Reset",
    Math.max(1, Math.ceil((resetAt - Date.now()) / 1000)).toString()
  );
}
