import { isIP } from "node:net";
import type { Request } from "express";

export function normalizeClientIp(value: string | undefined): string | undefined {
  if (typeof value !== "string") return undefined;
  const candidate = value.trim();
  if (!candidate || candidate.length > 45 || candidate.includes("%")) return undefined;
  const family = isIP(candidate);
  if (family === 4) return candidate;
  if (family !== 6) return undefined;

  const canonical = new URL(`http://[${candidate}]/`).hostname.slice(1, -1);
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(canonical);
  if (!mapped) return canonical;
  const high = Number.parseInt(mapped[1]!, 16);
  const low = Number.parseInt(mapped[2]!, 16);
  return [high >>> 8, high & 255, low >>> 8, low & 255].join(".");
}

export function sameClientIp(left: string, right: string): boolean {
  const canonical = normalizeClientIp(left);
  return canonical !== undefined && canonical === normalizeClientIp(right);
}

export function resolveClientIp(req: Pick<Request, "ip" | "socket">): string | undefined {
  // Express already applies the configured trusted-proxy chain to req.ip.
  return normalizeClientIp(req.ip) ?? normalizeClientIp(req.socket.remoteAddress);
}

export function getClientIp(req: Request): string {
  return resolveClientIp(req) ?? "unknown";
}
