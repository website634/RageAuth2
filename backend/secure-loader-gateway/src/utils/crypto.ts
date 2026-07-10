import crypto from "node:crypto";
import { env, sessionEncryptionKey } from "../config/env.js";

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

export function hashSecret(value: string): string {
  return crypto
    .createHmac("sha256", env.BACKEND_SESSION_SECRET)
    .update(value, "utf8")
    .digest("hex");
}

export function hashHwid(hardwareId: string): string {
  return hashSecret(`hwid:${hardwareId}`);
}

export function encryptString(value: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", sessionEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, encrypted]).toString("base64url");
}

export function decryptString(value: string): string {
  const raw = Buffer.from(value, "base64url");
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const encrypted = raw.subarray(28);
  const decipher = crypto.createDecipheriv("aes-256-gcm", sessionEncryptionKey(), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString("utf8");
}

export function sha256Hex(value: string | Buffer): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

export function hmacSha256Base64Url(key: Buffer, value: string): string {
  return crypto.createHmac("sha256", key).update(value, "utf8").digest("base64url");
}
