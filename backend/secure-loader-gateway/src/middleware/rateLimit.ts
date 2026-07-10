import type { NextFunction, Request, Response } from "express";
import rateLimit from "express-rate-limit";
import { hashHwid } from "../utils/crypto.js";
import { getClientIp } from "../utils/errors.js";

export const loginIpRateLimit = rateLimit({
  windowMs: 60_000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => getClientIp(req),
  message: { success: false, error: "Too many login attempts." }
});

const hwidAttempts = new Map<string, { count: number; resetAt: number }>();

export function loginHwidRateLimit(limit = 8, windowMs = 60_000) {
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
      res.status(429).json({ success: false, error: "Too many login attempts." });
      return;
    }
    next();
  };
}
