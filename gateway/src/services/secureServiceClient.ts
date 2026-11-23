import crypto, { X509Certificate } from "node:crypto";
import https from "node:https";
import { isIP } from "node:net";
import tls from "node:tls";
import { parseStrictUtf8Json } from "../utils/strictJson.js";

const SIGNATURE_PREFIX = "v1,hmac-sha256,";
const SIGNATURE_PATTERN = /^v1,hmac-sha256,[A-Za-z0-9_-]{43}$/;
const MAX_REQUEST_BYTES = 128 * 1024;

export type SecureServiceClientOptions = {
  name: string;
  url: string;
  sharedKey: Buffer;
  spkiSha256Pins: Buffer[];
  timeoutMs: number;
  maxResponseBytes?: number;
  clientCertificate?: Buffer;
  clientPrivateKey?: Buffer;
  certificateAuthority?: Buffer;
  requireMutualTls?: boolean;
};

export type SecureServiceResponse = {
  statusCode: number;
  body: unknown;
};

export class SecureServiceClient {
  private readonly name: string;
  private readonly endpoint: URL;
  private readonly sharedKey: Buffer;
  private readonly spkiSha256Pins: Buffer[];
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly clientCertificate?: Buffer;
  private readonly clientPrivateKey?: Buffer;
  private readonly certificateAuthority?: Buffer;

  constructor(options: SecureServiceClientOptions) {
    this.name = options.name;
    this.endpoint = new URL(options.url);
    this.sharedKey = Buffer.from(options.sharedKey);
    this.spkiSha256Pins = options.spkiSha256Pins.map((pin) =>
      Buffer.from(pin)
    );
    this.timeoutMs = options.timeoutMs;
    this.maxResponseBytes = options.maxResponseBytes ?? 64 * 1024;
    this.clientCertificate = options.clientCertificate
      ? Buffer.from(options.clientCertificate)
      : undefined;
    this.clientPrivateKey = options.clientPrivateKey
      ? Buffer.from(options.clientPrivateKey)
      : undefined;
    this.certificateAuthority = options.certificateAuthority
      ? Buffer.from(options.certificateAuthority)
      : undefined;

    if (
      this.endpoint.protocol !== "https:" ||
      this.endpoint.username ||
      this.endpoint.password ||
      this.endpoint.search ||
      this.endpoint.hash
    ) {
      throw new Error(`${this.name} endpoint must be a fixed HTTPS URL`);
    }
    if (
      this.sharedKey.length !== 32 ||
      this.spkiSha256Pins.length < 1 ||
      this.spkiSha256Pins.length > 2 ||
      this.spkiSha256Pins.some((pin) => pin.length !== 32) ||
      new Set(this.spkiSha256Pins.map((pin) => pin.toString("hex"))).size !==
        this.spkiSha256Pins.length
    ) {
      throw new Error(
        `${this.name} requires a 32-byte authentication key and one or two distinct SPKI pins`
      );
    }
    if (
      !Number.isSafeInteger(this.timeoutMs) ||
      this.timeoutMs < 500 ||
      this.timeoutMs > 10_000 ||
      !Number.isSafeInteger(this.maxResponseBytes) ||
      this.maxResponseBytes < 1024 ||
      this.maxResponseBytes > 1024 * 1024
    ) {
      throw new Error(`${this.name} transport bounds are invalid`);
    }
    if (
      Boolean(this.clientCertificate) !== Boolean(this.clientPrivateKey) ||
      (options.requireMutualTls === true &&
        (!this.clientCertificate || !this.clientPrivateKey))
    ) {
      throw new Error(
        `${this.name} mutual-TLS certificate and private key must be configured together`
      );
    }
  }

  async postJson(payload: unknown): Promise<SecureServiceResponse> {
    const requestBody = Buffer.from(JSON.stringify(payload), "utf8");
    if (requestBody.length < 2 || requestBody.length > MAX_REQUEST_BYTES) {
      requestBody.fill(0);
      throw new Error(`${this.name} request body is outside its size limit`);
    }

    const timestamp = Math.floor(Date.now() / 1000).toString();
    const nonce = crypto.randomBytes(24).toString("base64url");
    const requestBodyHash = sha256(requestBody);
    const requestSignature = this.sign([
      "rageauth-internal-service/v1",
      "POST",
      this.endpoint.pathname,
      requestBodyHash,
      timestamp,
      nonce
    ]);

    try {
      return await new Promise<SecureServiceResponse>((resolve, reject) => {
        let settled = false;
        const request = https.request(
          {
            protocol: "https:",
            hostname: this.endpoint.hostname,
            port: this.endpoint.port || 443,
            path: this.endpoint.pathname,
            method: "POST",
            agent: false,
            rejectUnauthorized: true,
            minVersion: "TLSv1.2",
            servername: isIP(this.endpoint.hostname)
              ? undefined
              : this.endpoint.hostname,
            cert: this.clientCertificate,
            key: this.clientPrivateKey,
            ca: this.certificateAuthority,
            checkServerIdentity: (hostname, certificate) => {
              const identityError = tls.checkServerIdentity(
                hostname,
                certificate
              );
              if (identityError) {
                return identityError;
              }
              try {
                const peer = new X509Certificate(certificate.raw);
                const spki = peer.publicKey.export({
                  format: "der",
                  type: "spki"
                });
                const digest = crypto.createHash("sha256").update(spki).digest();
                try {
                  let matched = false;
                  for (const pin of this.spkiSha256Pins) {
                    const currentMatch =
                      digest.length === pin.length &&
                      crypto.timingSafeEqual(digest, pin);
                    matched = currentMatch || matched;
                  }
                  if (!matched) {
                    return new Error(
                      `${this.name} TLS public-key pin did not match`
                    );
                  }
                } finally {
                  digest.fill(0);
                  spki.fill(0);
                }
              } catch {
                return new Error(
                  `${this.name} TLS certificate could not be pinned`
                );
              }
              return undefined;
            },
            headers: {
              accept: "application/json",
              "accept-encoding": "identity",
              "content-type": "application/json",
              "content-length": requestBody.length.toString(),
              "user-agent": "rageauth-loader-gateway/2",
              "x-rageauth-service-timestamp": timestamp,
              "x-rageauth-service-nonce": nonce,
              "x-rageauth-service-signature": requestSignature
            }
          },
          (response) => {
            const chunks: Buffer[] = [];
            let totalBytes = 0;
            response.on("data", (chunk: Buffer) => {
              totalBytes += chunk.length;
              if (totalBytes > this.maxResponseBytes) {
                for (const buffered of chunks) {
                  buffered.fill(0);
                }
                chunks.length = 0;
                response.destroy(
                  new Error(`${this.name} response exceeded its size limit`)
                );
                return;
              }
              chunks.push(Buffer.from(chunk));
            });
            response.on("error", finishReject);
            response.on("end", () => {
              const responseBody = Buffer.concat(chunks);
              for (const chunk of chunks) {
                chunk.fill(0);
              }
              const statusCode = response.statusCode ?? 0;
              try {
                if (
                  statusCode < 100 ||
                  statusCode > 599 ||
                  !isJsonContentType(response.headers["content-type"]) ||
                  !isIdentityEncoding(response.headers["content-encoding"])
                ) {
                  throw new Error(
                    `${this.name} returned invalid HTTP metadata`
                  );
                }
                const receivedSignature = singleHeader(
                  response.headers["x-rageauth-service-signature"]
                );
                const expectedSignature = this.sign([
                  "rageauth-internal-service-response/v1",
                  statusCode.toString(),
                  sha256(responseBody),
                  timestamp,
                  nonce
                ]);
                if (
                  !SIGNATURE_PATTERN.test(receivedSignature) ||
                  !timingSafeEqual(receivedSignature, expectedSignature)
                ) {
                  throw new Error(
                    `${this.name} response authentication failed`
                  );
                }
                const parsed = parseStrictUtf8Json(responseBody);
                finishResolve({ statusCode, body: parsed });
              } catch (error) {
                finishReject(error);
              } finally {
                responseBody.fill(0);
              }
            });
          }
        );

        const timer = setTimeout(() => {
          request.destroy(new Error(`${this.name} request timed out`));
        }, this.timeoutMs);
        timer.unref();
        request.on("error", finishReject);
        request.on("close", () => clearTimeout(timer));
        request.end(requestBody);

        function finishResolve(value: SecureServiceResponse): void {
          if (settled) {
            return;
          }
          settled = true;
          resolve(value);
        }

        function finishReject(error: unknown): void {
          if (settled) {
            return;
          }
          settled = true;
          reject(
            error instanceof Error
              ? error
              : new Error("Internal service request failed")
          );
        }
      });
    } finally {
      requestBody.fill(0);
    }
  }

  close(): void {
    this.sharedKey.fill(0);
    for (const pin of this.spkiSha256Pins) {
      pin.fill(0);
    }
    this.clientCertificate?.fill(0);
    this.clientPrivateKey?.fill(0);
    this.certificateAuthority?.fill(0);
  }

  private sign(parts: string[]): string {
    return `${SIGNATURE_PREFIX}${crypto
      .createHmac("sha256", this.sharedKey)
      .update(parts.join("\n"), "utf8")
      .digest("base64url")}`;
  }
}

function isJsonContentType(value: string | undefined): boolean {
  if (!value) {
    return false;
  }
  return /^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(value);
}

function isIdentityEncoding(value: string | undefined): boolean {
  return !value || value.toLowerCase() === "identity";
}

function singleHeader(value: string | string[] | undefined): string {
  return typeof value === "string" ? value : "";
}

function sha256(value: Buffer): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function timingSafeEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left, "utf8");
  const rightBuffer = Buffer.from(right, "utf8");
  try {
    return (
      leftBuffer.length === rightBuffer.length &&
      crypto.timingSafeEqual(leftBuffer, rightBuffer)
    );
  } finally {
    leftBuffer.fill(0);
    rightBuffer.fill(0);
  }
}
