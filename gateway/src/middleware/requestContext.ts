import { AsyncLocalStorage } from "node:async_hooks";
import type { NextFunction, Request, Response } from "express";
import { resolveClientIp } from "../utils/clientIp.js";
import { randomToken } from "../utils/crypto.js";

type RequestAuditContext = {
  requestId: string;
  startedAt: bigint;
  clientIp?: string;
};

const contexts = new WeakMap<Request, RequestAuditContext>();
const activeContext = new AsyncLocalStorage<RequestAuditContext>();

export function requestContext(
  req: Request,
  res: Response,
  next: NextFunction,
): void {
  const context = ensureContext(req);
  res.setHeader("x-request-id", context.requestId);
  activeContext.run(context, next);
}

export function getActiveRequestId(): string | undefined {
  return activeContext.getStore()?.requestId;
}

export function getActiveClientIp(): string | undefined {
  return activeContext.getStore()?.clientIp;
}

export function getRequestAuditContext(req: Request): {
  requestId: string;
  durationMs: number;
} {
  const context = ensureContext(req);
  return {
    requestId: context.requestId,
    durationMs: Number(process.hrtime.bigint() - context.startedAt) / 1_000_000,
  };
}

function ensureContext(req: Request): RequestAuditContext {
  const existing = contexts.get(req);
  if (existing) {
    return existing;
  }
  const context = {
    requestId: randomToken(12),
    startedAt: process.hrtime.bigint(),
    clientIp: resolveClientIp(req),
  };
  contexts.set(req, context);
  return context;
}

