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

const deviceAttempts = new Map<string, { count: number; resetAt: number }>();
const MAX_DEVICE_ATTEMPT_KEYS = 10_000;
const DEVICE_ATTEMPT_EVICTION_BATCH = 1_000;
let deviceAttemptInsertions = 0;

export function loginHwidRateLimit(securityEvents: SecurityEventService, limit = env.LOGIN_HWID_RATE_LIMIT, windowMs = 60_000) {
  return (req: Request, res: Response, next: NextFunction) => {
    const hardwareId = typeof req.body?.hardware_id === "string" ? req.body.hardware_id : "";
    const gpuHardwareId = typeof req.body?.gpu_hardware_id === "string" ? req.body.gpu_hardware_id : "";
    if (!hardwareId) {
      next();
      return;
    }
    const now = Date.now();
    const keys = [hashHwid(`machine:${hardwareId}`)];
    if (gpuHardwareId) {
      keys.push(hashHwid(`gpu:${gpuHardwareId}`));
    }
    const exceeded = keys.some((key) => incrementDeviceAttempt(key, now, windowMs) > limit);
    if (exceeded) {
      securityEvents.recordFromRequest(req, {
        type: "rate_limited",
        code: "rate_limited",
        message: "Login HWID rate limit exceeded.",
        hardwareId,
        gpuHardwareId: gpuHardwareId || undefined,
        loaderVersion: typeof req.body?.loader_version === "string" ? req.body.loader_version : undefined
      });
      res.status(429).json({ success: false, error: "Too many login attempts." });
      return;
    }
    next();
  };
}

function incrementDeviceAttempt(key: string, now: number, windowMs: number): number {
  const record = deviceAttempts.get(key);
  if (record && record.resetAt > now) {
    record.count += 1;
    return record.count;
  }

  deviceAttempts.set(key, { count: 1, resetAt: now + windowMs });
  deviceAttemptInsertions += 1;
  if (deviceAttemptInsertions % 256 === 0 || deviceAttempts.size > MAX_DEVICE_ATTEMPT_KEYS) {
    pruneDeviceAttempts(now);
  }
  return 1;
}

function pruneDeviceAttempts(now: number): void {
  for (const [key, record] of deviceAttempts) {
    if (record.resetAt <= now) {
      deviceAttempts.delete(key);
    }
  }
  if (deviceAttempts.size <= MAX_DEVICE_ATTEMPT_KEYS) {
    return;
  }
  let remaining = DEVICE_ATTEMPT_EVICTION_BATCH;
  for (const key of deviceAttempts.keys()) {
    deviceAttempts.delete(key);
    remaining -= 1;
    if (remaining === 0 || deviceAttempts.size <= MAX_DEVICE_ATTEMPT_KEYS) {
      break;
    }
  }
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
