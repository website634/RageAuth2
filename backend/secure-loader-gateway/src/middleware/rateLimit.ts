import type { NextFunction, Request, Response } from "express";
import rateLimit from "express-rate-limit";
import { env } from "../config/env.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import { hashHwid } from "../utils/crypto.js";
import { getClientIp } from "../utils/errors.js";

export function loginIpRateLimit(securityEvents: SecurityEventService) {
  return createRateLimit({
    securityEvents,
    name: "login_ip",
    limit: env.LOGIN_IP_RATE_LIMIT,
    message: "Too many login attempts."
  });
}

export function loaderStatusRateLimit(securityEvents: SecurityEventService) {
  return createRateLimit({
    securityEvents,
    name: "loader_status",
    limit: env.LOADER_STATUS_RATE_LIMIT,
    message: "Too many loader status checks."
  });
}

export function sessionRateLimit(securityEvents: SecurityEventService) {
  return createRateLimit({
    securityEvents,
    name: "session",
    limit: env.SESSION_RATE_LIMIT,
    message: "Too many session requests."
  });
}

export function adminRateLimit(securityEvents: SecurityEventService) {
  return createRateLimit({
    securityEvents,
    name: "admin",
    limit: env.ADMIN_RATE_LIMIT,
    message: "Too many admin requests."
  });
}

const hwidAttempts = new Map<string, { count: number; resetAt: number }>();

export function loginHwidRateLimit(securityEvents: SecurityEventService, limit = env.LOGIN_HWID_RATE_LIMIT, windowMs = 60_000) {
  return (req: Request, res: Response, next: NextFunction) => {
    const hardwareId = typeof req.body?.hardware_id === "string" ? req.body.hardware_id : "";
    if (!hardwareId) {
      next();
      return;
    }
    const key = hashHwid(hardwareId);
    const now = Date.now();
    const record = hwidAttempts.get(key);
    if (!record || record.resetAt <= now) {
      hwidAttempts.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    record.count += 1;
    if (record.count > limit) {
      securityEvents.recordFromRequest(req, {
        type: "rate_limited",
        code: "rate_limited",
        message: "Login HWID rate limit exceeded.",
        hardwareId,
        gpuHardwareId: typeof req.body?.gpu_hardware_id === "string" ? req.body.gpu_hardware_id : undefined,
        loaderVersion: typeof req.body?.loader_version === "string" ? req.body.loader_version : undefined
      });
      res.status(429).json({ success: false, error: "Too many login attempts." });
      return;
    }
    next();
  };
}

function createRateLimit(input: {
  securityEvents: SecurityEventService;
  name: string;
  limit: number;
  message: string;
}) {
  return rateLimit({
    windowMs: 60_000,
    limit: input.limit,
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => `${input.name}:${getClientIp(req)}`,
    handler: (req, res) => {
      input.securityEvents.recordFromRequest(req, {
        type: "rate_limited",
        code: "rate_limited",
        message: `${input.name} rate limit exceeded.`,
        hardwareId: typeof req.body?.hardware_id === "string" ? req.body.hardware_id : undefined,
        gpuHardwareId: typeof req.body?.gpu_hardware_id === "string" ? req.body.gpu_hardware_id : undefined,
        loaderVersion: typeof req.body?.loader_version === "string" ? req.body.loader_version : undefined
      });
      res.status(429).json({ success: false, error: input.message, code: "rate_limited" });
    }
  });
}
