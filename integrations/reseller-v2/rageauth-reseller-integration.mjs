import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign,
  verify,
} from "node:crypto";

const REQUEST_CONTEXT = "rageauth-reseller-integration-v1";
const RESPONSE_CONTEXT = "rageauth-reseller-integration-response-v1";
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const RESPONSE_WINDOW_SECONDS = 120;
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export class RageAuthIntegrationError extends Error {
  constructor(message, options = {}) {
    super(message);
    this.name = "RageAuthIntegrationError";
    this.status = options.status ?? 0;
    this.responseAuthenticated = options.responseAuthenticated ?? false;
    this.payload = options.payload;
  }
}

function b64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

function decodeB64url(value, label) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new TypeError(`${label} is not canonical base64url`);
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.toString("base64url") !== value) {
    throw new TypeError(`${label} is not canonical base64url`);
  }
  return decoded;
}

function sha256Hex(value) {
  return createHash("sha256").update(value).digest("hex");
}

function requestCanonical({ method, authority, path, rawQuery, body, timestamp, nonce }) {
  return Buffer.from(
    [
      REQUEST_CONTEXT,
      method.toUpperCase(),
      authority.toLowerCase(),
      path,
      sha256Hex(Buffer.from(rawQuery, "utf8")),
      sha256Hex(body),
      timestamp,
      nonce,
    ].join("\n"),
    "utf8",
  );
}

function responseCanonical({
  status,
  authority,
  path,
  body,
  requestTimestamp,
  requestNonce,
  responseTimestamp,
  responseNonce,
}) {
  return Buffer.from(
    [
      RESPONSE_CONTEXT,
      String(status),
      authority.toLowerCase(),
      path,
      sha256Hex(body),
      requestTimestamp,
      requestNonce,
      responseTimestamp,
      responseNonce,
    ].join("\n"),
    "utf8",
  );
}

async function readBounded(response, maximumBytes) {
  const declared = Number(response.headers.get("content-length") ?? "0");
  if (Number.isFinite(declared) && declared > maximumBytes) {
    throw new RageAuthIntegrationError("RageAuth response exceeds the size limit");
  }
  const reader = response.body?.getReader();
  if (!reader) return Buffer.alloc(0);
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maximumBytes) {
      await reader.cancel();
      throw new RageAuthIntegrationError("RageAuth response exceeds the size limit");
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks, total);
}

function parseBody(body, contentType) {
  if (body.length === 0) return undefined;
  if (contentType.toLowerCase().includes("application/json")) {
    return JSON.parse(body.toString("utf8"));
  }
  return body.toString("utf8");
}

export class RageAuthResellerIntegrationClient {
  constructor(options) {
    if (typeof window !== "undefined") {
      throw new TypeError("Reseller integration keys must stay server-side");
    }
    if (!options || !UUID_PATTERN.test(options.integrationId ?? "")) {
      throw new TypeError("integrationId must be a canonical lowercase UUID");
    }
    const endpoint = new URL(options.endpointUrl);
    if (
      endpoint.protocol !== "https:" ||
      endpoint.username ||
      endpoint.password ||
      endpoint.search ||
      endpoint.hash ||
      !endpoint.pathname.endsWith(`/${options.integrationId}`)
    ) {
      throw new TypeError("endpointUrl is not a valid RageAuth HTTPS endpoint");
    }
    this.integrationId = options.integrationId;
    this.endpointUrl = endpoint.toString().replace(/\/$/, "");
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxResponseBytes =
      options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.fetchImpl = options.fetchImpl ?? fetch;

    this.requestPrivateKey = createPrivateKey({
      key: decodeB64url(
        options.requestPrivateKeyPkcs8B64url,
        "requestPrivateKeyPkcs8B64url",
      ),
      format: "der",
      type: "pkcs8",
    });
    this.responsePublicKey = createPublicKey({
      key: decodeB64url(
        options.responsePublicKeySpkiB64url,
        "responsePublicKeySpkiB64url",
      ),
      format: "der",
      type: "spki",
    });
    if (
      this.requestPrivateKey.asymmetricKeyType !== "ed25519" ||
      this.responsePublicKey.asymmetricKeyType !== "ed25519"
    ) {
      throw new TypeError("RageAuth integration keys must be Ed25519 keys");
    }
    const responseJwk = this.responsePublicKey.export({ format: "jwk" });
    this.responseKeyId = sha256Hex(
      decodeB64url(responseJwk.x, "response public key"),
    );
  }

  async request(method, relativePath = "", payload) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(relativePath)) {
      throw new TypeError("RageAuth paths must be relative");
    }
    const base = new URL(`${this.endpointUrl}/`);
    const url = relativePath
      ? new URL(relativePath.replace(/^\/+/, ""), base)
      : new URL(this.endpointUrl);
    if (
      url.origin !== base.origin ||
      (url.pathname !== base.pathname.slice(0, -1) &&
        !url.pathname.startsWith(base.pathname))
    ) {
      throw new TypeError("RageAuth request escaped its reseller endpoint");
    }

    const body =
      payload === undefined
        ? Buffer.alloc(0)
        : Buffer.from(JSON.stringify(payload), "utf8");
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonce = b64url(randomBytes(24));
    const canonical = requestCanonical({
      method,
      authority: url.host,
      path: url.pathname,
      rawQuery: url.search.slice(1),
      body,
      timestamp,
      nonce,
    });
    const signature = b64url(sign(null, canonical, this.requestPrivateKey));
    const headers = {
      accept: "application/json",
      "cache-control": "no-store",
      "x-rageauth-integration-id": this.integrationId,
      "x-rageauth-timestamp": timestamp,
      "x-rageauth-nonce": nonce,
      "x-rageauth-signature": signature,
    };
    if (payload !== undefined) headers["content-type"] = "application/json";

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    let response;
    try {
      response = await this.fetchImpl(url, {
        method: method.toUpperCase(),
        headers,
        body: payload === undefined ? undefined : body,
        redirect: "manual",
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timeout);
    }
    if (response.status >= 300 && response.status < 400) {
      throw new RageAuthIntegrationError("RageAuth redirects are not accepted", {
        status: response.status,
      });
    }

    const responseBody = await readBounded(response, this.maxResponseBytes);
    const responseTimestamp = response.headers.get(
      "x-rageauth-response-timestamp",
    );
    const responseNonce = response.headers.get("x-rageauth-response-nonce");
    const responseSignature = response.headers.get(
      "x-rageauth-response-signature",
    );
    const responseKeyId = response.headers.get("x-rageauth-response-key-id");
    const hasAllSignatureHeaders = Boolean(
      responseTimestamp && responseNonce && responseSignature && responseKeyId,
    );
    const hasAnySignatureHeader = Boolean(
      responseTimestamp || responseNonce || responseSignature || responseKeyId,
    );
    let responseAuthenticated = false;
    if (hasAllSignatureHeaders) {
      if (!/^\d{10}$/.test(responseTimestamp)) {
        throw new RageAuthIntegrationError("RageAuth response timestamp is invalid");
      }
      if (
        Math.abs(Math.floor(Date.now() / 1000) - Number(responseTimestamp)) >
        RESPONSE_WINDOW_SECONDS
      ) {
        throw new RageAuthIntegrationError("RageAuth response timestamp is stale");
      }
      const responseNonceBytes = decodeB64url(responseNonce, "response nonce");
      const signatureBytes = decodeB64url(
        responseSignature,
        "response signature",
      );
      if (
        responseNonceBytes.length < 16 ||
        responseNonceBytes.length > 32 ||
        signatureBytes.length !== 64 ||
        responseKeyId !== this.responseKeyId
      ) {
        throw new RageAuthIntegrationError("RageAuth response key is invalid");
      }
      responseAuthenticated = verify(
        null,
        responseCanonical({
          status: response.status,
          authority: url.host,
          path: url.pathname,
          body: responseBody,
          requestTimestamp: timestamp,
          requestNonce: nonce,
          responseTimestamp,
          responseNonce,
        }),
        this.responsePublicKey,
        signatureBytes,
      );
      if (!responseAuthenticated) {
        throw new RageAuthIntegrationError("RageAuth response signature is invalid");
      }
    } else if (hasAnySignatureHeader || response.ok) {
      throw new RageAuthIntegrationError("RageAuth response signature is incomplete");
    }

    let parsed;
    try {
      parsed = parseBody(
        responseBody,
        response.headers.get("content-type") ?? "",
      );
    } catch {
      throw new RageAuthIntegrationError("RageAuth returned invalid JSON");
    }
    if (!response.ok) {
      const authenticatedMessage =
        typeof parsed?.detail === "string"
          ? parsed.detail
          : `RageAuth request failed with HTTP ${response.status}`;
      throw new RageAuthIntegrationError(
        responseAuthenticated
          ? authenticatedMessage
          : `RageAuth rejected authentication with HTTP ${response.status}`,
        {
          status: response.status,
          responseAuthenticated,
          payload: responseAuthenticated ? parsed : undefined,
        },
      );
    }
    return parsed;
  }

  me() {
    return this.request("GET");
  }

  settings() {
    return this.request("GET", "settings");
  }

  licenseTypes() {
    return this.request("GET", "license_types");
  }

  listLicenses() {
    return this.request("GET", "licenses");
  }

  getLicense(licenseId) {
    return this.request("GET", `licenses/${encodeURIComponent(licenseId)}`);
  }

  generateLicenses(input) {
    return this.request("POST", "licenses/generate", input);
  }

  licenseAction(licenseId, action, payload) {
    const allowed = new Set([
      "freeze",
      "unfreeze",
      "ban",
      "unban",
      "reset-hwid",
      "reset-gpu-hwid",
    ]);
    if (!allowed.has(action)) throw new TypeError("Unsupported license action");
    return this.request(
      "POST",
      `licenses/${encodeURIComponent(licenseId)}/${action}`,
      payload,
    );
  }

  addLicenseTime(licenseId, minutes) {
    return this.request(
      "POST",
      `licenses/${encodeURIComponent(licenseId)}/add-time`,
      { minutes },
    );
  }

  deleteLicense(licenseId) {
    return this.request("DELETE", `licenses/${encodeURIComponent(licenseId)}`);
  }

  analytics() {
    return this.request("GET", "analytics");
  }

  listUsers() {
    return this.request("GET", "users");
  }

  getUser(userId) {
    return this.request("GET", `users/${encodeURIComponent(userId)}`);
  }

  resetUserHwid(userId) {
    return this.request("POST", `users/${encodeURIComponent(userId)}/reset_hwid`);
  }

  resetUserGpuHwid(userId) {
    return this.request(
      "POST",
      `users/${encodeURIComponent(userId)}/reset_gpu_hwid`,
    );
  }

  addUserTime(userId, minutes) {
    return this.request("POST", `users/${encodeURIComponent(userId)}/add_time`, {
      minutes,
    });
  }
}
