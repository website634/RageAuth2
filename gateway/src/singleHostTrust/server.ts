import crypto from "node:crypto";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import type { TLSSocket } from "node:tls";
import { parseStrictUtf8Json } from "../utils/strictJson.js";
import { SingleHostAuditStore } from "./auditStore.js";
import type { TrustServiceConfig } from "./config.js";
import { TrustRedisStore } from "./redisStore.js";
import { signV2Message } from "./signingPolicy.js";

const MAX_REQUEST_BYTES = 128 * 1024;
const SIGNATURE_PREFIX = "v1,hmac-sha256,";
const SIGNATURE_PATTERN = /^v1,hmac-sha256,[A-Za-z0-9_-]{43}$/;

type RateBucket = { minute: number; count: number };

export type TrustNonceStore = Pick<
  TrustRedisStore,
  "connect" | "claimNonce" | "healthCheck" | "close"
>;

export type TrustAuditStore = Pick<
  SingleHostAuditStore,
  "connect" | "appendBatch" | "healthCheck" | "close"
>;

export class SingleHostTrustService {
  private readonly redis: TrustNonceStore;
  private readonly audit: TrustAuditStore | null;
  private readonly rateBuckets = new Map<string, RateBucket>();
  private apiServer: https.Server | null = null;
  private healthServer: http.Server | null = null;
  private inFlight = 0;
  private ready = false;
  private shuttingDown = false;

  constructor(
    private readonly config: TrustServiceConfig,
    dependencies: {
      redis?: TrustNonceStore;
      audit?: TrustAuditStore;
    } = {}
  ) {
    this.redis = dependencies.redis ?? new TrustRedisStore(config);
    this.audit = config.role === "audit"
      ? dependencies.audit ?? new SingleHostAuditStore(
        required(config.auditPath, "audit path"),
        required(config.auditMaxBytes, "audit maximum bytes"),
        Buffer.from(required(config.auditChainKey, "audit chain key")),
        Buffer.from(required(config.auditRecordKey, "audit record key"))
      )
      : null;
  }

  async start(): Promise<void> {
    await this.redis.connect();
    await this.audit?.connect();

    this.apiServer = https.createServer(
      {
        cert: this.config.serverCertificate,
        key: this.config.serverPrivateKey,
        ca: this.config.clientCertificateAuthority,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
        honorCipherOrder: true
      },
      (request, response) => {
        void this.handleApiRequest(request, response);
      }
    );
    configureServerBounds(this.apiServer);
    this.healthServer = http.createServer((request, response) => {
      void this.handleHealthRequest(request, response);
    });
    configureServerBounds(this.healthServer);

    await Promise.all([
      listen(this.apiServer, this.config.port, "0.0.0.0"),
      listen(this.healthServer, this.config.healthPort, "127.0.0.1")
    ]);
    this.ready = true;
  }

  async close(): Promise<void> {
    if (this.shuttingDown) return;
    this.shuttingDown = true;
    this.ready = false;
    await Promise.all([
      closeServer(this.apiServer),
      closeServer(this.healthServer)
    ]);
    await this.audit?.close();
    await this.redis.close();
    this.config.sharedKey.fill(0);
    this.config.serverPrivateKey.fill(0);
    this.config.signingPrivateKey = undefined;
  }

  addresses(): {
    api: ReturnType<https.Server["address"]>;
    health: ReturnType<http.Server["address"]>;
  } {
    return {
      api: this.apiServer?.address() ?? null,
      health: this.healthServer?.address() ?? null
    };
  }

  private async handleApiRequest(
    request: IncomingMessage,
    response: ServerResponse
  ): Promise<void> {
    const timestamp = singleRawHeader(
      request,
      "x-rageauth-service-timestamp"
    ) ?? "";
    const nonce = singleRawHeader(request, "x-rageauth-service-nonce") ?? "";
    if (this.inFlight >= this.config.maxInFlight) {
      sendAuthenticatedJson(
        response,
        this.config.sharedKey,
        timestamp,
        nonce,
        503,
        { success: false, error: "Service unavailable." }
      );
      request.resume();
      return;
    }
    this.inFlight += 1;
    try {
      const clientFingerprint = verifyTransport(
        request,
        this.config,
        timestamp,
        nonce
      );
      if (!this.takeRateLimit(clientFingerprint)) {
        throw new ServiceError(429, "Rate limit exceeded.");
      }
      const body = await readBoundedBody(request);
      try {
        await this.verifyRequestAuthentication(
          request,
          body,
          timestamp,
          nonce,
          clientFingerprint
        );
        const parsed = parseCanonicalJson(body);
        const result = await this.performOperation(parsed);
        sendAuthenticatedJson(
          response,
          this.config.sharedKey,
          timestamp,
          nonce,
          200,
          result
        );
      } finally {
        body.fill(0);
      }
    } catch (error) {
      const status = error instanceof ServiceError ? error.status : 401;
      sendAuthenticatedJson(
        response,
        this.config.sharedKey,
        timestamp,
        nonce,
        status,
        {
          success: false,
          error:
            status === 429
              ? "Rate limit exceeded."
              : status === 503
                ? "Service unavailable."
                : "Unauthorized."
        }
      );
      request.resume();
    } finally {
      this.inFlight -= 1;
    }
  }

  private async verifyRequestAuthentication(
    request: IncomingMessage,
    body: Buffer,
    timestamp: string,
    nonce: string,
    clientFingerprint: string
  ): Promise<void> {
    const signature = singleRawHeader(
      request,
      "x-rageauth-service-signature"
    );
    if (!signature || !SIGNATURE_PATTERN.test(signature)) {
      throw new ServiceError(401, "Request signature is missing");
    }
    const bodyHash = sha256(body);
    const expected = serviceSignature(this.config.sharedKey, [
      "rageauth-internal-service/v1",
      "POST",
      this.config.requestPath,
      bodyHash,
      timestamp,
      nonce
    ]);
    if (!timingSafeTextEqual(signature, expected)) {
      throw new ServiceError(401, "Request signature is invalid");
    }
    const claimed = await this.redis.claimNonce({
      clientFingerprint,
      nonce,
      requestDigest: bodyHash,
      ttlSeconds: this.config.signatureWindowSeconds * 2 + 10
    });
    if (!claimed) {
      throw new ServiceError(409, "Request nonce was already used");
    }
  }

  private async performOperation(value: unknown): Promise<unknown> {
    if (!isRecord(value)) {
      throw new ServiceError(400, "Request body is invalid");
    }
    if (this.config.role === "signer") {
      requireExactKeys(value, ["key_id", "message", "operation", "version"]);
      if (
        value.version !== 1 ||
        value.operation !== "ed25519_sign" ||
        value.key_id !== this.config.signingKeyId ||
        typeof value.message !== "string"
      ) {
        throw new ServiceError(400, "Signing request is invalid");
      }
      let signature: Buffer;
      try {
        signature = signV2Message({
          encodedMessage: value.message,
          keyId: required(this.config.signingKeyId, "signing key ID"),
          applicationId: required(
            this.config.signingApplicationId,
            "signing application ID"
          ),
          privateKey: required(this.config.signingPrivateKey, "signing key")
        });
      } catch {
        throw new ServiceError(400, "Signing request violates policy");
      }
      try {
        return {
          version: 1,
          algorithm: "ed25519",
          key_id: this.config.signingKeyId,
          signature: signature.toString("base64url")
        };
      } finally {
        signature.fill(0);
      }
    }

    if (value.operation === "health") {
      requireExactKeys(value, ["operation", "request_id", "version"]);
      if (
        value.version !== 1 ||
        typeof value.request_id !== "string" ||
        !/^[A-Za-z0-9_-]{24}$/.test(value.request_id)
      ) {
        throw new ServiceError(400, "Health request is invalid");
      }
      return {
        version: 1,
        request_id: value.request_id,
        status: "ok"
      };
    }
    requireExactKeys(value, ["operation", "records", "request_id", "version"]);
    if (
      value.version !== 1 ||
      value.operation !== "append_security_events" ||
      typeof value.request_id !== "string" ||
      !Array.isArray(value.records) ||
      !this.audit
    ) {
      throw new ServiceError(400, "Audit append request is invalid");
    }
    const result = await this.audit.appendBatch(value.request_id, value.records);
    return {
      version: 1,
      request_id: value.request_id,
      accepted_count: result.acceptedCount,
      cursor: result.cursor
    };
  }

  private async handleHealthRequest(
    request: IncomingMessage,
    response: ServerResponse
  ): Promise<void> {
    const path = request.url ?? "";
    if (
      request.method !== "GET" ||
      (path !== "/health/live" && path !== "/health/ready")
    ) {
      sendHealthJson(response, 404, { ok: false });
      request.resume();
      return;
    }
    if (path === "/health/live") {
      sendHealthJson(response, 200, { ok: true, status: "alive" });
      return;
    }
    const healthy =
      this.ready &&
      (await this.redis.healthCheck()) &&
      (await this.audit?.healthCheck() ?? true);
    sendHealthJson(response, healthy ? 200 : 503, {
      ok: healthy,
      status: healthy ? "ready" : "not_ready"
    });
  }

  private takeRateLimit(subject: string): boolean {
    const minute = Math.floor(Date.now() / 60_000);
    const current = this.rateBuckets.get(subject);
    if (!current || current.minute !== minute) {
      this.rateBuckets.set(subject, { minute, count: 1 });
      if (this.rateBuckets.size > 64) {
        for (const [key, bucket] of this.rateBuckets) {
          if (bucket.minute !== minute) this.rateBuckets.delete(key);
        }
      }
      return true;
    }
    current.count += 1;
    return current.count <= this.config.maxRequestsPerMinute;
  }
}

function verifyTransport(
  request: IncomingMessage,
  config: TrustServiceConfig,
  timestamp: string,
  nonce: string
): string {
  if (
    request.method !== "POST" ||
    request.url !== config.requestPath ||
    singleRawHeader(request, "content-type") !== "application/json" ||
    rawHeaderValues(request, "content-encoding").length !== 0 ||
    rawHeaderValues(request, "transfer-encoding").length !== 0
  ) {
    throw new ServiceError(400, "HTTP metadata is invalid");
  }
  const contentLength = singleRawHeader(request, "content-length");
  if (
    !contentLength ||
    !/^(?:[1-9][0-9]{0,5})$/.test(contentLength) ||
    Number(contentLength) > MAX_REQUEST_BYTES
  ) {
    throw new ServiceError(413, "Request body is too large");
  }
  if (
    !/^[1-9][0-9]{9}$/.test(timestamp) ||
    !/^[A-Za-z0-9_-]{32}$/.test(nonce)
  ) {
    throw new ServiceError(401, "Request freshness headers are invalid");
  }
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - Number(timestamp)) > config.signatureWindowSeconds) {
    throw new ServiceError(401, "Request timestamp is outside its window");
  }
  const socket = request.socket as TLSSocket;
  if (!socket.authorized || !socket.encrypted) {
    throw new ServiceError(401, "Mutual TLS is required");
  }
  const certificate = socket.getPeerCertificate(true);
  if (!certificate.raw) {
    throw new ServiceError(401, "Client certificate is missing");
  }
  const fingerprint = crypto
    .createHash("sha256")
    .update(certificate.raw)
    .digest("hex");
  if (!config.allowedClientFingerprints.has(fingerprint)) {
    throw new ServiceError(401, "Client certificate is not allowed");
  }
  return fingerprint;
}

async function readBoundedBody(request: IncomingMessage): Promise<Buffer> {
  const expectedLength = Number(singleRawHeader(request, "content-length"));
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for await (const raw of request) {
      const chunk = Buffer.from(raw);
      total += chunk.length;
      if (total > MAX_REQUEST_BYTES || total > expectedLength) {
        chunk.fill(0);
        throw new ServiceError(413, "Request body exceeded its size limit");
      }
      chunks.push(chunk);
    }
    if (total !== expectedLength) {
      throw new ServiceError(400, "Request body length did not match");
    }
    return Buffer.concat(chunks);
  } finally {
    for (const chunk of chunks) chunk.fill(0);
  }
}

function parseCanonicalJson(body: Buffer): unknown {
  const parsed = parseStrictUtf8Json(body);
  const canonical = Buffer.from(JSON.stringify(parsed), "utf8");
  try {
    if (!canonical.equals(body)) {
      throw new ServiceError(400, "Request JSON is not canonical");
    }
  } finally {
    canonical.fill(0);
  }
  return parsed;
}

function sendAuthenticatedJson(
  response: ServerResponse,
  key: Buffer,
  timestamp: string,
  nonce: string,
  status: number,
  body: unknown
): void {
  if (response.headersSent || response.destroyed) return;
  const serialized = Buffer.from(JSON.stringify(body), "utf8");
  const signature = serviceSignature(key, [
    "rageauth-internal-service-response/v1",
    status.toString(),
    sha256(serialized),
    timestamp,
    nonce
  ]);
  response.writeHead(status, {
    "cache-control": "no-store",
    "content-type": "application/json",
    "content-length": serialized.length.toString(),
    "x-content-type-options": "nosniff",
    "x-rageauth-service-signature": signature
  });
  response.end(serialized, () => serialized.fill(0));
}

function sendHealthJson(
  response: ServerResponse,
  status: number,
  body: unknown
): void {
  const serialized = Buffer.from(JSON.stringify(body), "utf8");
  response.writeHead(status, {
    "cache-control": "no-store",
    "content-type": "application/json",
    "content-length": serialized.length.toString(),
    "x-content-type-options": "nosniff"
  });
  response.end(serialized, () => serialized.fill(0));
}

function serviceSignature(key: Buffer, parts: string[]): string {
  return `${SIGNATURE_PREFIX}${crypto
    .createHmac("sha256", key)
    .update(parts.join("\n"), "utf8")
    .digest("base64url")}`;
}

function sha256(value: Buffer): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function singleRawHeader(
  request: IncomingMessage,
  name: string
): string | null {
  const matches = rawHeaderValues(request, name);
  return matches.length === 1 ? matches[0]! : null;
}

function rawHeaderValues(
  request: IncomingMessage,
  name: string
): string[] {
  const target = name.toLowerCase();
  const matches: string[] = [];
  for (let index = 0; index < request.rawHeaders.length; index += 2) {
    if (request.rawHeaders[index]?.toLowerCase() === target) {
      matches.push(request.rawHeaders[index + 1] ?? "");
    }
  }
  return matches;
}

function requireExactKeys(
  value: Record<string, unknown>,
  expected: readonly string[]
): void {
  const actual = Object.keys(value).sort();
  const sortedExpected = [...expected].sort();
  if (
    actual.length !== sortedExpected.length ||
    !actual.every((key, index) => key === sortedExpected[index])
  ) {
    throw new ServiceError(400, "Request fields are invalid");
  }
}

function timingSafeTextEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  try {
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } finally {
    a.fill(0);
    b.fill(0);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function configureServerBounds(server: http.Server | https.Server): void {
  server.requestTimeout = 10_000;
  server.headersTimeout = 5_000;
  server.keepAliveTimeout = 2_000;
  server.maxHeadersCount = 24;
  server.maxRequestsPerSocket = 100;
}

async function listen(
  server: http.Server | https.Server,
  port: number,
  host: string
): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error) => {
      server.off("listening", onListening);
      reject(error);
    };
    const onListening = () => {
      server.off("error", onError);
      resolve();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, host);
  });
}

async function closeServer(
  server: http.Server | https.Server | null
): Promise<void> {
  if (!server?.listening) return;
  await new Promise<void>((resolve) => {
    server.close(() => resolve());
    setTimeout(() => {
      server.closeAllConnections();
      resolve();
    }, 5_000).unref();
  });
}

function required<T>(value: T | undefined, label: string): T {
  if (value === undefined) throw new Error(`Missing ${label}`);
  return value;
}

class ServiceError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}
