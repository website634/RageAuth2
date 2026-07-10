import { createHash, createHmac, randomBytes } from "node:crypto";

export function canonicalRequest(input: {
  timestamp: string;
  nonce: string;
  method: string;
  path: string;
  body: string;
}): string {
  const bodyHash = createHash("sha256").update(input.body, "utf8").digest("hex");
  return [
    input.timestamp,
    input.nonce,
    input.method.toUpperCase(),
    input.path,
    bodyHash
  ].join("\n");
}

export function signedHeaders(input: {
  serviceToken: string;
  signingKey: string;
  method: string;
  path: string;
  body: string;
  timestamp?: string;
  nonce?: string;
}): Record<string, string> {
  const timestamp = input.timestamp ?? Math.floor(Date.now() / 1000).toString();
  const nonce = input.nonce ?? randomBytes(24).toString("base64url");
  const canonical = canonicalRequest({
    timestamp,
    nonce,
    method: input.method,
    path: input.path,
    body: input.body
  });
  const signature = createHmac("sha256", input.signingKey)
    .update(canonical, "utf8")
    .digest("hex");
  return {
    Authorization: `Bearer ${input.serviceToken}`,
    "Content-Type": "application/json",
    "x-rageauth-timestamp": timestamp,
    "x-rageauth-nonce": nonce,
    "x-rageauth-signature": signature
  };
}
