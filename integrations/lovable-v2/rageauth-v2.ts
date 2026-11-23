const DEFAULT_ADMIN_BASE_URL = "https://api.ragebyte.xyz/v2-control-api/admin";
const DEFAULT_RESELLER_BASE_URL =
  "https://api.ragebyte.xyz/v2-control-api/reseller";
const SIGNATURE_PREFIX = "v1,hmac-sha256,";
const RESPONSE_WINDOW_SECONDS = 60;
const DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const ABSOLUTE_MAX_RESPONSE_BYTES = 32 * 1024 * 1024;

export type LicenseCharacterSet =
  | "upper_alnum"
  | "lower_alnum"
  | "mixed_alnum"
  | "letters"
  | "lower_letters"
  | "mixed_letters"
  | "numbers"
  | "hex";

export type LicenseStatusFilter =
  | "all"
  | "unused"
  | "used"
  | "active"
  | "lifetime"
  | "expired"
  | "frozen"
  | "banned";

export interface GenerateLicensesInput {
  count: number;
  duration_minutes?: number;
  lifetime?: boolean;
  license_type_id?: string;
  reseller_id?: string;
  is_credentials_license?: boolean;
  code_prefix?: string;
  code_pattern?: string;
  code_character_set?: LicenseCharacterSet;
  note?: string | null;
}

export interface GeneratedLicenses {
  count: number;
  codes: string[];
  duration_minutes?: number | null;
  lifetime?: boolean;
  license_type_id?: string | null;
  reseller_id?: string | null;
  cost_cents?: number;
}

export interface AssignedLicensesToReseller {
  reseller_id: string;
  requested_count: number;
  matched_count: number;
  assigned_count: number;
  already_assigned_count: number;
}

export interface LicensePage {
  items: Record<string, unknown>[];
  limit: number;
  offset: number;
  returned: number;
  has_more: boolean;
}

export interface CreateResellerSpaceInput {
  name: string;
  unlimited_access?: boolean;
  max_keys_total?: number | null;
  scopes?: string[];
  token_expires_at?: string | null;
}

export interface ResellerSpace {
  id: string;
  application_id: string;
  name: string;
  is_active: boolean;
  unlimited_access: boolean;
  max_keys_total: number | null;
  generated_licenses: number;
  activated_licenses: number;
  token_id: string | null;
  token_prefix: string | null;
  scopes: string[] | null;
  token_expires_at: string | null;
  token_last_used_at: string | null;
  token_created_at: string | null;
  created_at: string;
}

export interface CreatedResellerSpace extends ResellerSpace {
  access_token: string;
  token_type: "bearer";
}

export interface CreateResellerIntegrationInput {
  name?: string;
  scopes?: string[];
  allowed_ip_cidrs?: string[];
  rate_limit_per_minute?: number;
  expires_at?: string | null;
}

export interface RotateResellerIntegrationInput {
  name?: string;
  scopes?: string[];
  allowed_ip_cidrs?: string[];
  rate_limit_per_minute?: number;
  expires_at?: string | null;
  clear_expiry?: boolean;
  rotate_endpoint_id?: boolean;
}

export interface ResellerIntegration {
  id: string;
  endpoint_id: string;
  application_id: string;
  reseller_id: string;
  name: string;
  endpoint_url: string;
  documentation_url: string;
  credential_type: "ed25519";
  request_key_fingerprint: string;
  response_public_key_spki_b64url: string;
  response_key_fingerprint: string;
  scopes: string[];
  allowed_ip_cidrs: string[];
  rate_limit_per_minute: number;
  signature_window_seconds: number;
  expires_at: string | null;
  last_used_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ProvisionedResellerIntegration extends ResellerIntegration {
  request_private_key_pkcs8_b64url: string;
  private_key_displayed_once: true;
}

export interface RageAuthV2AdminClientOptions {
  adminApiKey: string;
  requestSigningKeyBase64: string;
  responseSigningKeyBase64: string;
  baseUrl?: string;
  timeoutMs?: number;
  maxResponseBytes?: number;
  fetchImpl?: typeof fetch;
}

export interface RageAuthV2ResellerClientOptions {
  accessToken: string;
  baseUrl?: string;
  timeoutMs?: number;
  maxResponseBytes?: number;
  fetchImpl?: typeof fetch;
}

export class RageAuthHttpError extends Error {
  readonly status: number;
  readonly requestId: string | null;
  readonly responseAuthenticated: boolean;
  readonly payload: unknown;

  constructor(
    status: number,
    message: string,
    options: {
      requestId?: string | null;
      responseAuthenticated?: boolean;
      payload?: unknown;
    } = {},
  ) {
    super(message);
    this.name = "RageAuthHttpError";
    this.status = status;
    this.requestId = options.requestId ?? null;
    this.responseAuthenticated = options.responseAuthenticated ?? false;
    this.payload = options.payload;
  }
}

export class RageAuthProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RageAuthProtocolError";
  }
}

function assertServerRuntime(): void {
  if (typeof window !== "undefined") {
    throw new RageAuthProtocolError(
      "RageAuth credentials must only be used in a server or edge function",
    );
  }
}

function normalizeBaseUrl(value: string): string {
  const url = new URL(value);
  if (url.protocol !== "https:") {
    throw new RageAuthProtocolError("RageAuth API base URL must use HTTPS");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new RageAuthProtocolError("RageAuth API base URL is malformed");
  }
  return url.toString().replace(/\/$/, "");
}

function joinApiUrl(baseUrl: string, relativePath: string): URL {
  if (/^[a-z][a-z0-9+.-]*:/i.test(relativePath)) {
    throw new RageAuthProtocolError("API paths must be relative");
  }
  return new URL(relativePath.replace(/^\/+/, ""), `${baseUrl}/`);
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function compareUnicodeCodePoints(left: string, right: string): number {
  const leftPoints = Array.from(left, (character) => character.codePointAt(0)!);
  const rightPoints = Array.from(
    right,
    (character) => character.codePointAt(0)!,
  );
  const length = Math.min(leftPoints.length, rightPoints.length);
  for (let index = 0; index < length; index += 1) {
    if (leftPoints[index] !== rightPoints[index]) {
      return leftPoints[index]! - rightPoints[index]!;
    }
  }
  return leftPoints.length - rightPoints.length;
}

function canonicalQuery(url: URL): string {
  return [...url.searchParams.entries()]
    .sort(([leftKey, leftValue], [rightKey, rightValue]) => {
      const keyOrder = compareUnicodeCodePoints(leftKey, rightKey);
      return keyOrder || compareUnicodeCodePoints(leftValue, rightValue);
    })
    .map(([key, value]) => `${encodeRfc3986(key)}=${encodeRfc3986(value)}`)
    .join("&");
}

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function decodeBase64(value: string, label: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value) || value.length % 4 !== 0) {
    throw new RageAuthProtocolError(`${label} is not canonical base64`);
  }
  let binary: string;
  try {
    binary = atob(value);
  } catch {
    throw new RageAuthProtocolError(`${label} is not valid base64`);
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (bytes.length !== 32) {
    throw new RageAuthProtocolError(`${label} must decode to 32 bytes`);
  }
  return bytes;
}

function decodeBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]{43}$/.test(value)) {
    throw new RageAuthProtocolError("RageAuth signature encoding is invalid");
  }
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=";
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (base64Url(bytes) !== value) {
    throw new RageAuthProtocolError(
      "RageAuth signature is not canonical base64url",
    );
  }
  return bytes;
}

function randomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64Url(bytes);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", toArrayBuffer(bytes)),
  );
  return [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function importHmacKey(bytes: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    toArrayBuffer(bytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

async function signHmac(key: CryptoKey, value: string): Promise<string> {
  const signature = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value)),
  );
  return `${SIGNATURE_PREFIX}${base64Url(signature)}`;
}

async function verifyHmac(
  key: CryptoKey,
  value: string,
  signature: string,
): Promise<boolean> {
  if (!signature.startsWith(SIGNATURE_PREFIX)) return false;
  const raw = decodeBase64Url(signature.slice(SIGNATURE_PREFIX.length));
  return crypto.subtle.verify(
    "HMAC",
    key,
    toArrayBuffer(raw),
    new TextEncoder().encode(value),
  );
}

function parseResponseBody(bytes: Uint8Array, contentType: string): unknown {
  if (bytes.length === 0) return undefined;
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  if (contentType.toLowerCase().includes("application/json")) {
    return JSON.parse(text);
  }
  return text;
}

function errorMessage(status: number, payload: unknown): string {
  if (payload && typeof payload === "object" && "detail" in payload) {
    const detail = (payload as { detail?: unknown }).detail;
    if (typeof detail === "string") return detail;
  }
  return `RageAuth API returned HTTP ${status}`;
}

function validateMaxResponseBytes(value: number | undefined): number {
  const selected = value ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (
    !Number.isSafeInteger(selected) ||
    selected < 1_024 ||
    selected > ABSOLUTE_MAX_RESPONSE_BYTES
  ) {
    throw new RageAuthProtocolError(
      `maxResponseBytes must be between 1024 and ${ABSOLUTE_MAX_RESPONSE_BYTES}`,
    );
  }
  return selected;
}

async function readBoundedResponse(
  response: Response,
  maximumBytes: number,
): Promise<Uint8Array> {
  const contentLength = response.headers.get("content-length");
  if (contentLength && /^\d+$/.test(contentLength)) {
    const declared = Number(contentLength);
    if (!Number.isSafeInteger(declared) || declared > maximumBytes) {
      throw new RageAuthProtocolError(
        "RageAuth response exceeds the size limit",
      );
    }
  }
  if (!response.body) return new Uint8Array();

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel();
        throw new RageAuthProtocolError(
          "RageAuth response exceeds the size limit",
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function pathSegment(value: string): string {
  if (!value)
    throw new RageAuthProtocolError("Path identifier cannot be empty");
  return encodeRfc3986(value);
}

export function buildCanonicalRequest(input: {
  method: string;
  url: URL;
  headers: Record<string, string>;
  bodyHash: string;
  timestamp: string;
  nonce: string;
}): string {
  const canonicalHeaders = Object.entries(input.headers)
    .map(([name, value]) => [name.toLowerCase(), value] as const)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
    .map(([name, value]) => `${name}:${value}`)
    .join("\n");
  return [
    input.method.toUpperCase(),
    input.url.pathname,
    canonicalQuery(input.url),
    canonicalHeaders,
    input.bodyHash,
    input.timestamp,
    input.nonce,
  ].join("\n");
}

export function buildCanonicalResponse(input: {
  status: number;
  bodyHash: string;
  requestSignature: string;
  requestTimestamp: string;
  requestNonce: string;
  responseTimestamp: string;
}): string {
  return [
    String(input.status),
    input.bodyHash,
    input.requestSignature,
    input.requestTimestamp,
    input.requestNonce,
    input.responseTimestamp,
  ].join("\n");
}

export class RageAuthV2AdminClient {
  private readonly adminApiKey: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly fetchImpl: typeof fetch;
  private readonly requestKey: Promise<CryptoKey>;
  private readonly responseKey: Promise<CryptoKey>;

  constructor(options: RageAuthV2AdminClientOptions) {
    assertServerRuntime();
    if (!/^ak_[A-Za-z0-9_-]{29}$/.test(options.adminApiKey)) {
      throw new RageAuthProtocolError("Admin API key format is invalid");
    }
    this.adminApiKey = options.adminApiKey;
    this.baseUrl = normalizeBaseUrl(options.baseUrl ?? DEFAULT_ADMIN_BASE_URL);
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.maxResponseBytes = validateMaxResponseBytes(options.maxResponseBytes);
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.requestKey = importHmacKey(
      decodeBase64(options.requestSigningKeyBase64, "Request signing key"),
    );
    this.responseKey = importHmacKey(
      decodeBase64(options.responseSigningKeyBase64, "Response signing key"),
    );
  }

  async request<T>(
    method: string,
    relativePath: string,
    payload?: unknown,
  ): Promise<T> {
    const url = joinApiUrl(this.baseUrl, relativePath);
    const body =
      payload === undefined
        ? new Uint8Array()
        : new TextEncoder().encode(JSON.stringify(payload));
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonce = randomBase64Url(24);
    const requestId = randomBase64Url(12);
    const authorization = `Bearer ${this.adminApiKey}`;
    const signedHeaders: Record<string, string> = {
      accept: "application/json",
      authorization,
      host: url.host,
      "x-request-id": requestId,
    };
    if (payload !== undefined)
      signedHeaders["content-type"] = "application/json";
    const bodyHash = await sha256Hex(body);
    const canonical = buildCanonicalRequest({
      method,
      url,
      headers: signedHeaders,
      bodyHash,
      timestamp,
      nonce,
    });
    const requestSignature = await signHmac(await this.requestKey, canonical);
    const headers = new Headers({
      accept: "application/json",
      authorization,
      "x-request-id": requestId,
      "x-timestamp": timestamp,
      "x-nonce": nonce,
      "x-signature": requestSignature,
    });
    if (payload !== undefined) headers.set("content-type", "application/json");

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    let response: Response;
    try {
      response = await this.fetchImpl(url, {
        method,
        headers,
        body: payload === undefined ? undefined : body,
        redirect: "manual",
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timeout);
    }

    const responseBytes = await readBoundedResponse(
      response,
      this.maxResponseBytes,
    );
    const responseSignature = response.headers.get("x-signature");
    const responseTimestamp = response.headers.get("x-timestamp");
    let authenticated = false;
    if (responseSignature && responseTimestamp) {
      if (!/^\d{10}$/.test(responseTimestamp)) {
        throw new RageAuthProtocolError(
          "RageAuth response timestamp is malformed",
        );
      }
      const responseTime = Number(responseTimestamp);
      if (
        Math.abs(Math.floor(Date.now() / 1000) - responseTime) >
        RESPONSE_WINDOW_SECONDS
      ) {
        throw new RageAuthProtocolError("RageAuth response timestamp is stale");
      }
      const responseCanonical = buildCanonicalResponse({
        status: response.status,
        bodyHash: await sha256Hex(responseBytes),
        requestSignature,
        requestTimestamp: timestamp,
        requestNonce: nonce,
        responseTimestamp,
      });
      authenticated = await verifyHmac(
        await this.responseKey,
        responseCanonical,
        responseSignature,
      );
      if (!authenticated) {
        throw new RageAuthProtocolError(
          "RageAuth response signature is invalid",
        );
      }
    } else if (response.ok) {
      throw new RageAuthProtocolError(
        "RageAuth success response was not signed",
      );
    }

    let parsed: unknown;
    try {
      parsed = parseResponseBody(
        responseBytes,
        response.headers.get("content-type") ?? "",
      );
    } catch {
      throw new RageAuthProtocolError(
        "RageAuth returned an invalid response body",
      );
    }
    if (!response.ok) {
      throw new RageAuthHttpError(
        response.status,
        authenticated
          ? errorMessage(response.status, parsed)
          : `RageAuth rejected the request with HTTP ${response.status}`,
        {
          requestId,
          responseAuthenticated: authenticated,
          payload: authenticated ? parsed : undefined,
        },
      );
    }
    return parsed as T;
  }

  generateLicenses(input: GenerateLicensesInput): Promise<GeneratedLicenses> {
    return this.request("POST", "licenses/generate", input);
  }

  assignLicensesToReseller(
    resellerId: string,
    codes: string[],
  ): Promise<AssignedLicensesToReseller> {
    return this.request("POST", "licenses/assign-reseller", {
      reseller_id: resellerId,
      codes,
    });
  }

  listLicenses(
    options: {
      limit?: number;
      offset?: number;
      status?: LicenseStatusFilter;
      search?: string;
      resellerId?: string;
    } = {},
  ): Promise<LicensePage> {
    const query = new URLSearchParams({
      limit: String(options.limit ?? 100),
      offset: String(options.offset ?? 0),
      status: options.status ?? "all",
    });
    if (options.search) query.set("search", options.search);
    if (options.resellerId) query.set("reseller_id", options.resellerId);
    return this.request("GET", `licenses?${query}`);
  }

  getLicenseByCode(code: string): Promise<Record<string, unknown>> {
    return this.request("GET", `licenses/by-code/${pathSegment(code)}`);
  }

  getLicense(licenseId: string): Promise<Record<string, unknown>> {
    return this.request("GET", `licenses/${pathSegment(licenseId)}`);
  }

  deleteLicense(licenseId: string): Promise<void> {
    return this.request("DELETE", `licenses/${pathSegment(licenseId)}`);
  }

  licenseAction(
    licenseId: string,
    action:
      | "freeze"
      | "unfreeze"
      | "ban"
      | "unban"
      | "reset-hwid"
      | "reset-gpu-hwid",
    payload?: unknown,
  ): Promise<Record<string, unknown> | void> {
    return this.request(
      "POST",
      `licenses/${pathSegment(licenseId)}/${action}`,
      payload,
    );
  }

  addLicenseTime(
    licenseId: string,
    minutes: number,
  ): Promise<Record<string, unknown>> {
    return this.request("POST", `licenses/${pathSegment(licenseId)}/add-time`, {
      minutes,
    });
  }

  getLicenseGate(): Promise<Record<string, unknown>> {
    return this.request("GET", "licenses/gate");
  }

  freezeLicenseGate(): Promise<Record<string, unknown>> {
    return this.request("POST", "licenses/gate/freeze");
  }

  unfreezeLicenseGate(): Promise<Record<string, unknown>> {
    return this.request("POST", "licenses/gate/unfreeze");
  }

  addFrozenLicenseTime(input: {
    operation_id: string;
    minutes: number;
    reason?: string;
  }): Promise<Record<string, unknown>> {
    return this.request("POST", "licenses/gate/add-time", input);
  }

  listResellerSpaces(): Promise<ResellerSpace[]> {
    return this.request("GET", "reseller-spaces");
  }

  createResellerSpace(
    input: CreateResellerSpaceInput,
  ): Promise<CreatedResellerSpace> {
    return this.request("POST", "reseller-spaces", input);
  }

  getResellerSpace(resellerId: string): Promise<ResellerSpace> {
    return this.request("GET", `reseller-spaces/${pathSegment(resellerId)}`);
  }

  rotateResellerToken(
    resellerId: string,
    input: { scopes?: string[]; token_expires_at?: string | null } = {},
  ): Promise<CreatedResellerSpace> {
    return this.request(
      "POST",
      `reseller-spaces/${pathSegment(resellerId)}/rotate-token`,
      input,
    );
  }

  revokeResellerToken(resellerId: string): Promise<void> {
    return this.request(
      "POST",
      `reseller-spaces/${pathSegment(resellerId)}/revoke-token`,
    );
  }

  disableResellerSpace(resellerId: string): Promise<void> {
    return this.request("DELETE", `reseller-spaces/${pathSegment(resellerId)}`);
  }

  createResellerIntegration(
    resellerId: string,
    input: CreateResellerIntegrationInput = {},
  ): Promise<ProvisionedResellerIntegration> {
    return this.request(
      "POST",
      `reseller-spaces/${pathSegment(resellerId)}/integration`,
      input,
    );
  }

  getResellerIntegration(resellerId: string): Promise<ResellerIntegration> {
    return this.request(
      "GET",
      `reseller-spaces/${pathSegment(resellerId)}/integration`,
    );
  }

  rotateResellerIntegration(
    resellerId: string,
    input: RotateResellerIntegrationInput = {},
  ): Promise<ProvisionedResellerIntegration> {
    return this.request(
      "POST",
      `reseller-spaces/${pathSegment(resellerId)}/integration/rotate-key`,
      input,
    );
  }

  revokeResellerIntegration(resellerId: string): Promise<void> {
    return this.request(
      "DELETE",
      `reseller-spaces/${pathSegment(resellerId)}/integration`,
    );
  }
}

export class RageAuthV2ResellerClient {
  private readonly accessToken: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: RageAuthV2ResellerClientOptions) {
    assertServerRuntime();
    if (!/^rgr_[A-Za-z0-9_-]{43}$/.test(options.accessToken)) {
      throw new RageAuthProtocolError(
        "Reseller access token format is invalid",
      );
    }
    this.accessToken = options.accessToken;
    this.baseUrl = normalizeBaseUrl(
      options.baseUrl ?? DEFAULT_RESELLER_BASE_URL,
    );
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.maxResponseBytes = validateMaxResponseBytes(options.maxResponseBytes);
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  async request<T>(
    method: string,
    relativePath: string,
    payload?: unknown,
  ): Promise<T> {
    const url = joinApiUrl(this.baseUrl, relativePath);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    let response: Response;
    try {
      response = await this.fetchImpl(url, {
        method,
        redirect: "manual",
        signal: controller.signal,
        headers: {
          accept: "application/json",
          authorization: `Bearer ${this.accessToken}`,
          ...(payload === undefined
            ? {}
            : { "content-type": "application/json" }),
        },
        body: payload === undefined ? undefined : JSON.stringify(payload),
      });
    } finally {
      clearTimeout(timeout);
    }
    const bytes = await readBoundedResponse(response, this.maxResponseBytes);
    let parsed: unknown;
    try {
      parsed = parseResponseBody(
        bytes,
        response.headers.get("content-type") ?? "",
      );
    } catch {
      throw new RageAuthProtocolError(
        "RageAuth reseller API returned invalid data",
      );
    }
    if (!response.ok) {
      throw new RageAuthHttpError(
        response.status,
        errorMessage(response.status, parsed),
        {
          payload: parsed,
        },
      );
    }
    return parsed as T;
  }

  me(): Promise<Record<string, unknown>> {
    return this.request("GET", "me");
  }

  settings(): Promise<Record<string, unknown>> {
    return this.request("GET", "settings");
  }

  analytics(): Promise<Record<string, unknown>> {
    return this.request("GET", "analytics");
  }

  listLicenses(): Promise<Record<string, unknown>[]> {
    return this.request("GET", "licenses");
  }

  getLicense(licenseId: string): Promise<Record<string, unknown>> {
    return this.request("GET", `licenses/${pathSegment(licenseId)}`);
  }

  generateLicenses(input: GenerateLicensesInput): Promise<GeneratedLicenses> {
    return this.request("POST", "licenses/generate", input);
  }

  licenseAction(
    licenseId: string,
    action:
      | "freeze"
      | "unfreeze"
      | "ban"
      | "unban"
      | "reset-hwid"
      | "reset-gpu-hwid",
    payload?: unknown,
  ): Promise<Record<string, unknown> | void> {
    return this.request(
      "POST",
      `licenses/${pathSegment(licenseId)}/${action}`,
      payload,
    );
  }

  addLicenseTime(
    licenseId: string,
    minutes: number,
  ): Promise<Record<string, unknown>> {
    return this.request("POST", `licenses/${pathSegment(licenseId)}/add-time`, {
      minutes,
    });
  }

  deleteLicense(licenseId: string): Promise<void> {
    return this.request("DELETE", `licenses/${pathSegment(licenseId)}`);
  }

  listUsers(): Promise<Record<string, unknown>[]> {
    return this.request("GET", "users");
  }

  getUser(userId: string): Promise<Record<string, unknown>> {
    return this.request("GET", `users/${pathSegment(userId)}`);
  }

  resetUserHwid(userId: string): Promise<void> {
    return this.request("POST", `users/${pathSegment(userId)}/reset_hwid`);
  }

  resetUserGpuHwid(userId: string): Promise<void> {
    return this.request("POST", `users/${pathSegment(userId)}/reset_gpu_hwid`);
  }

  addUserTime(
    userId: string,
    minutes: number,
  ): Promise<Record<string, unknown>> {
    return this.request("POST", `users/${pathSegment(userId)}/add_time`, {
      minutes,
    });
  }
}
