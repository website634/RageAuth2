import crypto from "node:crypto";
import http, {
  type IncomingHttpHeaders,
  type IncomingMessage,
  type ServerResponse
} from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { type TLSSocket } from "node:tls";
import { Agent, fetch as undiciFetch } from "undici";
import {
  createCoreRequestSignature,
  createCoreResponseSignature,
  isCoreTimestamp,
  sha256Hex,
  verifyCoreRequestSignature,
  verifyCoreResponseSignature,
  type CoreRequestSignatureContext
} from "../utils/coreSigning.js";
import { parseStrictUtf8Json } from "../utils/strictJson.js";
import { signedRequestNonceTtlSeconds } from "../utils/requestFreshness.js";
import { normalizeClientIp } from "../utils/clientIp.js";
import {
  isSafeDisplayText,
  isSafeUserVariableName
} from "../utils/displayText.js";
import { verifyCoreTlsIdentity } from "../utils/tlsPinning.js";
import type { CoreAdapterConfig } from "./config.js";
import type { CoreNonceStore } from "./nonceStore.js";
import {
  CoreAdapterSessionCodec,
  type DecodedAdapterSession
} from "./sessionCodec.js";

type AdapterRoute = {
  method: "GET" | "POST" | "PUT";
  upstreamPath: string;
  body:
    | "none"
    | "login"
    | "empty_object"
    | "user_variable"
    | "legacy_identity_upgrade"
    | "v2_identity_upgrade";
  bearer: boolean;
  userVariableName?: string;
  fileId?: string;
};

type CoreFetchResponse = {
  ok: boolean;
  status: number;
  headers: { get(name: string): string | null };
  body: {
    cancel(reason?: unknown): Promise<void>;
    getReader(): {
      read(): Promise<
        | { done: true; value?: never }
        | { done: false; value: Uint8Array }
      >;
      cancel(reason?: unknown): Promise<void>;
      releaseLock(): void;
    };
  } | null;
};

type AdapterLogger = (record: Record<string, string | number | boolean>) => void;

const ROUTES = new Map<string, AdapterRoute>([
  [
    "/api/integration/auth/login",
    {
      method: "POST",
      upstreamPath: "auth/login",
      body: "login",
      bearer: false
    }
  ],
  [
    "/api/integration/auth/upgrade_legacy_device_identity",
    {
      method: "POST",
      upstreamPath: "auth/upgrade_legacy_device_identity",
      body: "legacy_identity_upgrade",
      bearer: true
    }
  ],
  [
    "/api/integration/auth/upgrade_v2_device_identity",
    {
      method: "POST",
      upstreamPath: "auth/upgrade_v2_device_identity",
      body: "v2_identity_upgrade",
      bearer: true
    }
  ],
  [
    "/api/integration/app_context",
    {
      method: "GET",
      upstreamPath: "app_context",
      body: "none",
      bearer: true
    }
  ],
  [
    "/api/integration/auth/session",
    {
      method: "GET",
      upstreamPath: "auth/session",
      body: "none",
      bearer: true
    }
  ],
  [
    "/api/integration/user_variables",
    {
      method: "GET",
      upstreamPath: "user_variables",
      body: "none",
      bearer: true
    }
  ],
  [
    "/api/integration/auth/session/rotate",
    {
      method: "POST",
      upstreamPath: "auth/session/rotate",
      body: "empty_object",
      bearer: true
    }
  ],
  [
    "/api/integration/auth/presence/offline",
    {
      method: "POST",
      upstreamPath: "auth/presence/offline",
      body: "empty_object",
      bearer: true
    }
  ]
]);

const USER_VARIABLE_ROUTE_PREFIX = "/api/integration/user_variables/";
const CONTEXT_FILE_ROUTE_PREFIX = "/api/integration/v2/files/";
const CONTEXT_FILE_ROUTE_SUFFIX = "/content";
const CANONICAL_UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function resolveRoute(path: string): AdapterRoute | undefined {
  const staticRoute = ROUTES.get(path);
  if (staticRoute) {
    return staticRoute;
  }
  if (
    path.startsWith(CONTEXT_FILE_ROUTE_PREFIX) &&
    path.endsWith(CONTEXT_FILE_ROUTE_SUFFIX)
  ) {
    const fileId = path.slice(
      CONTEXT_FILE_ROUTE_PREFIX.length,
      -CONTEXT_FILE_ROUTE_SUFFIX.length
    );
    if (CANONICAL_UUID.test(fileId)) {
      return {
        method: "GET",
        upstreamPath: `v2/files/${fileId}/content`,
        body: "none",
        bearer: true,
        fileId
      };
    }
    return undefined;
  }
  if (!path.startsWith(USER_VARIABLE_ROUTE_PREFIX)) {
    return undefined;
  }
  const encodedName = path.slice(USER_VARIABLE_ROUTE_PREFIX.length);
  if (!encodedName || encodedName.includes("/")) {
    return undefined;
  }
  let name: string;
  try {
    name = decodeURIComponent(encodedName);
  } catch {
    return undefined;
  }
  if (
    !isSafeUserVariableName(name) ||
    encodeURIComponent(name) !== encodedName
  ) {
    return undefined;
  }
  return {
    method: "PUT",
    upstreamPath: `user_variables/${encodedName}`,
    body: "user_variable",
    bearer: true,
    userVariableName: name
  };
}

function safeLogPath(path: string): string {
  if (path === "/health/ready" || ROUTES.has(path)) {
    return path;
  }
  const route = resolveRoute(path);
  if (route?.fileId) {
    return "/api/integration/v2/files/{file_id}/content";
  }
  return route ? "/api/integration/user_variables/{name}" : "rejected";
}

const SENSITIVE_SINGLETON_HEADERS = new Set([
  "authorization",
  "content-length",
  "content-type",
  "host",
  "transfer-encoding",
  "x-api-key",
  "x-api-secret",
  "x-nonce",
  "x-rageauth-client-ip",
  "x-signature",
  "x-timestamp"
]);
const ACCEPTED_UPSTREAM_STATUSES = new Set([
  200,
  400,
  401,
  403,
  404,
  409,
  423,
  429,
  413,
  503
]);

export class CoreAdapter {
  private readonly dispatcher: Agent;
  private readonly sessionCodec: CoreAdapterSessionCodec;
  private readonly logger: AdapterLogger;
  private server: https.Server | null = null;
  private healthServer: http.Server | null = null;
  private inFlight = 0;
  private closing = false;

  constructor(
    private readonly config: CoreAdapterConfig,
    private readonly nonceStore: CoreNonceStore,
    logger: AdapterLogger = defaultLogger
  ) {
    if (config.production && !nonceStore.durable) {
      throw new Error("Production core adapter requires a durable nonce store");
    }
    this.logger = logger;
    this.sessionCodec = new CoreAdapterSessionCodec(
      config.sessionIndexKey,
      config.sessionEncryptionKey,
      config.sessionRecordSigningKey,
      config.sessionTtlSeconds
    );
    this.dispatcher = new Agent({
      connections: 4,
      pipelining: 1,
      allowH2: false,
      headersTimeout: config.requestTimeoutMs,
      bodyTimeout: config.requestTimeoutMs,
      maxHeaderSize: 16 * 1024,
      maxResponseSize: Math.max(
        config.maxResponseBytes,
        config.maxFileResponseBytes
      ),
      maxRequestsPerClient: 1_000,
      connect: {
        minVersion: "TLSv1.2",
        rejectUnauthorized: true,
        ca: config.upstreamCertificateAuthority ?? undefined,
        checkServerIdentity: (hostname, certificate) =>
          verifyCoreTlsIdentity(
            hostname,
            certificate,
            config.upstreamTlsPins
          )
      }
    });
  }

  async start(): Promise<void> {
    if (this.server || this.healthServer) {
      throw new Error("Core adapter is already running");
    }
    if (
      this.config.port !== 0 &&
      this.config.port === this.config.healthPort
    ) {
      throw new Error("Core adapter API and liveness ports must be distinct");
    }
    await this.nonceStore.connect();

    const server = https.createServer(
      {
        cert: this.config.serverCertificate,
        key: this.config.serverPrivateKey,
        ca: [this.config.clientCertificateAuthority],
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: "TLSv1.2",
        maxVersion: "TLSv1.3",
        honorCipherOrder: true
      },
      (request, response) => {
        void this.handleRequest(request, response);
      }
    );
    hardenServer(server, this.config.requestTimeoutMs);
    server.on("secureConnection", (socket) => {
      socket.disableRenegotiation();
      socket.setNoDelay(true);
    });

    const healthServer = http.createServer((request, response) => {
      if (
        request.method !== "GET" ||
        request.url !== "/health/live" ||
        request.headers.host === undefined
      ) {
        sendPlainJson(response, 404, { status: "not_found" });
        return;
      }
      sendPlainJson(response, this.closing ? 503 : 200, {
        status: this.closing ? "stopping" : "live"
      });
    });
    hardenServer(healthServer, 2_000);

    try {
      await Promise.all([
        listen(server, this.config.port, this.config.bindHost),
        listen(healthServer, this.config.healthPort, "127.0.0.1")
      ]);
    } catch (error) {
      await Promise.allSettled([closeServer(server), closeServer(healthServer)]);
      await this.nonceStore.close().catch(() => undefined);
      throw error;
    }
    this.server = server;
    this.healthServer = healthServer;
    this.logger({
      event: "core_adapter_started",
      port: this.apiAddress().port,
      health_port: this.healthAddress().port
    });
  }

  apiAddress(): AddressInfo {
    const address = this.server?.address();
    if (!address || typeof address === "string") {
      throw new Error("Core adapter API is not listening");
    }
    return address;
  }

  healthAddress(): AddressInfo {
    const address = this.healthServer?.address();
    if (!address || typeof address === "string") {
      throw new Error("Core adapter liveness endpoint is not listening");
    }
    return address;
  }

  async close(): Promise<void> {
    if (this.closing) {
      return;
    }
    this.closing = true;
    const server = this.server;
    const healthServer = this.healthServer;
    this.server = null;
    this.healthServer = null;
    await Promise.allSettled([
      server ? closeServer(server) : Promise.resolve(),
      healthServer ? closeServer(healthServer) : Promise.resolve(),
      this.dispatcher.close(),
      this.nonceStore.close()
    ]);
    wipeConfigSecrets(this.config);
    this.logger({ event: "core_adapter_stopped" });
  }

  private async handleRequest(
    request: IncomingMessage,
    response: ServerResponse
  ): Promise<void> {
    if (this.closing || this.inFlight >= this.config.maxInFlight) {
      request.socket.destroy();
      return;
    }
    this.inFlight += 1;
    let requestSignature: CoreRequestSignatureContext | null = null;
    let requestId = "unavailable";
    let path = "invalid";
    try {
      const clientFingerprint = assertAuthorizedClient(
        request.socket as TLSSocket,
        this.config.allowedClientFingerprints
      );
      assertSingletonHeaders(request);
      const parsedUrl = parseInboundUrl(request);
      path = parsedUrl.pathname;
      requestId = parseRequestId(request.headers["x-request-id"]);

      if (path === "/health/ready") {
        if (request.method !== "GET" || parsedUrl.search || hasRequestBody(request)) {
          throw new AdapterRequestError(404, "route_rejected");
        }
        const ready =
          (await this.nonceStore.healthCheck()) &&
          (await this.upstreamHealthCheck());
        sendPlainJson(response, ready ? 200 : 503, {
          status: ready ? "ready" : "unavailable"
        });
        this.logRequest("core_adapter_readiness", requestId, path, ready ? 200 : 503, clientFingerprint);
        return;
      }

      const route = resolveRoute(path);
      if (
        !route ||
        request.method !== route.method ||
        parsedUrl.search ||
        request.headers.expect !== undefined ||
        request.headers["content-encoding"] !== undefined
      ) {
        throw new AdapterRequestError(404, "route_rejected");
      }

      const body = await readBoundedRequest(request, this.config.maxRequestBytes);
      try {
        validateTransportHeaders(request.headers, route, body.length);
        assertInboundCredentials(request.headers, this.config);
        requestSignature = await this.verifyAndReserveRequest(
          request,
          parsedUrl,
          body
        );
        validateRoutePayload(route, body);
        const upstream = await this.executeRoute(
          route,
          request.headers,
          body,
          requestId
        );
        try {
          sendSignedJson(
            response,
            upstream.status,
            upstream.body,
            requestSignature,
            this.config.responseSigningKey,
            requestId
          );
          this.logRequest(
            "core_adapter_request_completed",
            requestId,
            path,
            upstream.status,
            clientFingerprint
          );
        } finally {
          upstream.body.fill(0);
        }
      } finally {
        body.fill(0);
      }
    } catch (error) {
      const normalized = normalizeAdapterError(error);
      if (!response.headersSent && !response.destroyed) {
        const body = Buffer.from(
          JSON.stringify({
            code: normalized.publicCode,
            message: "RageAuth core validation unavailable."
          }),
          "utf8"
        );
        try {
          if (requestSignature) {
            sendSignedJson(
              response,
              normalized.status,
              body,
              requestSignature,
              this.config.responseSigningKey,
              requestId
            );
          } else {
            sendBuffer(response, normalized.status, body, requestId);
          }
        } finally {
          body.fill(0);
        }
      } else if (!response.destroyed) {
        response.destroy();
      }
      this.logRequest(
        normalized.event,
        requestId,
        path,
        normalized.status,
        "unavailable"
      );
    } finally {
      this.inFlight -= 1;
    }
  }

  private async verifyAndReserveRequest(
    request: IncomingMessage,
    url: URL,
    body: Buffer
  ): Promise<CoreRequestSignatureContext> {
    const signature = headerValue(request.headers["x-signature"]);
    const timestamp = headerValue(request.headers["x-timestamp"]);
    const nonce = headerValue(request.headers["x-nonce"]);
    const timestampNumber = Number(timestamp);
    if (
      !isCoreTimestamp(timestamp) ||
      Math.abs(Math.floor(Date.now() / 1_000) - timestampNumber) >
        this.config.signatureWindowSeconds
    ) {
      throw new AdapterRequestError(401, "request_authentication_failed");
    }
    const headers = signingHeaders(request.headers);
    if (
      !verifyCoreRequestSignature({
        method: request.method ?? "",
        url,
        headers,
        body,
        key: this.config.inboundRequestSigningKey,
        signature,
        timestamp,
        nonce
      })
    ) {
      throw new AdapterRequestError(401, "request_authentication_failed");
    }
    if (!(await this.nonceStore.reserve(
      nonce,
      signedRequestNonceTtlSeconds(this.config.signatureWindowSeconds)
    ))) {
      throw new AdapterRequestError(409, "request_replay_rejected");
    }
    return { signature, timestamp, nonce };
  }

  private async executeRoute(
    route: AdapterRoute,
    inboundHeaders: IncomingHttpHeaders,
    body: Buffer,
    requestId: string
  ): Promise<{ status: number; body: Buffer }> {
    const clientIp = authenticatedClientIp(inboundHeaders);
    if (route.upstreamPath === "auth/login") {
      const upstream = await this.forwardToCore(
        route,
        body,
        requestId,
        clientIp
      );
      if (upstream.status !== 200) {
        return upstream;
      }
      try {
        const parsed = parseStrictUtf8Json(upstream.body) as {
          session_token: string;
        };
        return await this.createAdapterSession(parsed.session_token);
      } finally {
        upstream.body.fill(0);
      }
    }

    const adapterToken = bearerToken(inboundHeaders);
    if (!adapterToken) {
      return sessionInvalidResponse();
    }
    if (route.upstreamPath === "auth/session/rotate") {
      return await this.rotateAdapterSession(
        adapterToken,
        route,
        body,
        requestId,
        clientIp
      );
    }
    if (route.upstreamPath === "auth/presence/offline") {
      return await this.closeAdapterSession(
        adapterToken,
        route,
        body,
        requestId,
        clientIp
      );
    }

    const session = await this.readAdapterSession(adapterToken);
    if (!session || session.state !== "active") {
      return sessionInvalidResponse();
    }
    const refreshed = await this.refreshAdapterSession(session);
    if (!refreshed) {
      return sessionInvalidResponse();
    }
    return await this.forwardToCore(
      route,
      body,
      requestId,
      clientIp,
      session.coreToken
    );
  }

  private async createAdapterSession(
    coreToken: string
  ): Promise<{ status: number; body: Buffer }> {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const created = this.sessionCodec.createActive(coreToken);
      let stored: boolean;
      try {
        stored = await this.nonceStore.createSession(
          created.key,
          created.serialized,
          this.config.sessionTtlSeconds
        );
      } catch (error) {
        const recovered = await this.nonceStore
          .getSession(created.key)
          .catch(() => null);
        if (recovered === created.serialized) {
          stored = true;
        } else {
          throw error;
        }
      }
      if (stored) {
        return {
          status: 200,
          body: jsonBuffer({ session_token: created.token })
        };
      }
    }
    throw new AdapterRequestError(503, "adapter_session_collision");
  }

  private async rotateAdapterSession(
    oldToken: string,
    route: AdapterRoute,
    body: Buffer,
    requestId: string,
    clientIp: string | undefined
  ): Promise<{ status: number; body: Buffer }> {
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const current = await this.readAdapterSession(oldToken);
      if (!current) {
        return sessionInvalidResponse();
      }
      if (current.state === "superseded") {
        return {
          status: 200,
          body: jsonBuffer({ session_token: current.replacementToken })
        };
      }
      if (current.state === "closing") {
        return sessionInvalidResponse();
      }

      const upstream = await this.forwardToCore(
        route,
        body,
        requestId,
        clientIp,
        current.coreToken
      );
      if (upstream.status !== 200) {
        return upstream;
      }
      let replacementCoreToken: string;
      try {
        const parsed = parseStrictUtf8Json(upstream.body) as {
          session_token: string;
        };
        replacementCoreToken = parsed.session_token;
      } finally {
        upstream.body.fill(0);
      }

      const replacement = this.sessionCodec.createActive(replacementCoreToken);
      const superseded = this.sessionCodec.createSuperseded(
        oldToken,
        replacement.token
      );
      let result: "rotated" | "changed" | "collision";
      try {
        result = await this.nonceStore.rotateSession({
          oldKey: current.key,
          expectedOldValue: current.serialized,
          supersededOldValue: superseded.serialized,
          oldTtlSeconds: this.config.rotationRecoveryTtlSeconds,
          newKey: replacement.key,
          newValue: replacement.serialized,
          newTtlSeconds: this.config.sessionTtlSeconds
        });
      } catch (error) {
        const recovered = await this.readAdapterSession(oldToken).catch(() => null);
        if (recovered?.state === "superseded") {
          if (recovered.replacementToken !== replacement.token) {
            await this.closeOrphanedCoreSession(
              replacementCoreToken,
              requestId,
              clientIp
            );
          }
          return {
            status: 200,
            body: jsonBuffer({ session_token: recovered.replacementToken })
          };
        }
        throw error;
      }
      if (result === "rotated") {
        return {
          status: 200,
          body: jsonBuffer({ session_token: replacement.token })
        };
      }
      await this.closeOrphanedCoreSession(
        replacementCoreToken,
        requestId,
        clientIp
      );
      if (result === "changed") {
        continue;
      }
    }
    throw new AdapterRequestError(503, "adapter_session_rotation_failed");
  }

  private async closeOrphanedCoreSession(
    coreToken: string,
    requestId: string,
    clientIp: string | undefined
  ): Promise<void> {
    const offlineRoute = ROUTES.get(
      "/api/integration/auth/presence/offline"
    );
    if (!offlineRoute) {
      return;
    }
    const body = Buffer.from("{}", "utf8");
    try {
      const response = await this.forwardToCore(
        offlineRoute,
        body,
        requestId,
        clientIp,
        coreToken
      );
      response.body.fill(0);
    } catch {
      // The orphan is bounded by the core session TTL if cleanup is unavailable.
    } finally {
      body.fill(0);
    }
  }

  private async closeAdapterSession(
    token: string,
    route: AdapterRoute,
    body: Buffer,
    requestId: string,
    clientIp: string | undefined
  ): Promise<{ status: number; body: Buffer }> {
    let session = await this.readAdapterSession(token);
    if (!session) {
      return offlineSuccessResponse();
    }
    if (session.state === "superseded") {
      await this.deleteAdapterSession(session);
      return offlineSuccessResponse();
    }
    if (session.state === "active") {
      const closing = this.sessionCodec.createClosing(token, session.coreToken);
      let replaced: boolean;
      try {
        replaced = await this.nonceStore.replaceSession(
          session.key,
          session.serialized,
          closing.serialized,
          this.config.rotationRecoveryTtlSeconds
        );
      } catch (error) {
        const recovered = await this.readAdapterSession(token).catch(() => null);
        if (recovered?.state === "closing") {
          session = recovered;
          replaced = true;
        } else {
          throw error;
        }
      }
      if (!replaced) {
        session = await this.readAdapterSession(token);
        if (!session) {
          return offlineSuccessResponse();
        }
        if (session.state === "superseded") {
          await this.deleteAdapterSession(session);
          return offlineSuccessResponse();
        }
        if (session.state !== "closing") {
          throw new AdapterRequestError(503, "adapter_session_close_conflict");
        }
      } else {
        session = this.sessionCodec.decode(token, closing.serialized);
      }
    }
    if (session.state !== "closing") {
      throw new AdapterRequestError(503, "adapter_session_close_failed");
    }
    const upstream = await this.forwardToCore(
      route,
      body,
      requestId,
      clientIp,
      session.coreToken
    );
    try {
      if (upstream.status !== 200 && upstream.status !== 401 && upstream.status !== 403) {
        return { status: upstream.status, body: Buffer.from(upstream.body) };
      }
      await this.deleteAdapterSession(session);
      return offlineSuccessResponse();
    } finally {
      upstream.body.fill(0);
    }
  }

  private async readAdapterSession(
    token: string
  ): Promise<DecodedAdapterSession | null> {
    if (!/^ca2_[A-Za-z0-9_-]{43}$/.test(token)) {
      return null;
    }
    const key = this.sessionCodec.tokenKey(token);
    const serialized = await this.nonceStore.getSession(key);
    if (!serialized) {
      return null;
    }
    try {
      return this.sessionCodec.decode(token, serialized);
    } catch {
      throw new AdapterRequestError(502, "adapter_session_integrity_rejected");
    }
  }

  private async refreshAdapterSession(
    session: Extract<DecodedAdapterSession, { state: "active" }>
  ): Promise<boolean> {
    try {
      if (
        await this.nonceStore.refreshSession(
          session.key,
          session.serialized,
          this.config.sessionTtlSeconds
        )
      ) {
        return true;
      }
    } catch {
      // Resolve an ambiguous Redis acknowledgement by reading the exact record.
    }
    const recovered = await this.nonceStore.getSession(session.key);
    return recovered === session.serialized;
  }

  private async deleteAdapterSession(
    session: DecodedAdapterSession
  ): Promise<void> {
    try {
      if (await this.nonceStore.deleteSession(session.key, session.serialized)) {
        return;
      }
    } catch {
      // Resolve an ambiguous Redis acknowledgement below.
    }
    const recovered = await this.nonceStore.getSession(session.key);
    if (recovered !== null) {
      throw new AdapterRequestError(
        503,
        recovered === session.serialized
          ? "adapter_session_delete_failed"
          : "adapter_session_delete_conflict"
      );
    }
  }

  private async forwardToCore(
    route: AdapterRoute,
    body: Buffer,
    requestId: string,
    clientIp: string | undefined,
    coreBearerToken?: string
  ): Promise<{ status: number; body: Buffer }> {
    const url = new URL(route.upstreamPath, this.config.upstreamBaseUrl);
    const headers: Record<string, string> = {
      accept: "application/json",
      "accept-encoding": "identity",
      "x-api-key": this.config.upstreamApiKey.toString("utf8"),
      "x-api-secret": this.config.upstreamApiSecret.toString("utf8"),
      "x-request-id": requestId
    };
    if (clientIp) {
      headers["x-rageauth-client-ip"] = clientIp;
    }
    if (route.body !== "none") {
      headers["content-type"] = "application/json";
    }
    if (route.bearer) {
      if (!coreBearerToken) {
        throw new AdapterRequestError(502, "adapter_core_session_missing");
      }
      headers.authorization = `Bearer ${coreBearerToken}`;
    }
    headers.host = this.config.upstreamHostHeader || url.host;
    const outboundSignature = createCoreRequestSignature({
      method: route.method,
      url,
      headers,
      body,
      key: this.config.upstreamRequestSigningKey
    });
    headers["x-signature"] = outboundSignature.signature;
    headers["x-timestamp"] = outboundSignature.timestamp;
    headers["x-nonce"] = outboundSignature.nonce;
    if (!this.config.upstreamHostHeader) {
      delete headers.host;
    }

    let response: CoreFetchResponse;
    try {
      response = await undiciFetch(url, {
        method: route.method,
        headers,
        body: route.body !== "none" ? body : undefined,
        dispatcher: this.dispatcher,
        redirect: "error",
        signal: AbortSignal.timeout(this.config.requestTimeoutMs)
      }) as unknown as CoreFetchResponse;
    } catch {
      throw new AdapterRequestError(502, "upstream_network_error");
    }
    const responseBody = await readBoundedCoreResponse(
      response,
      route.fileId
        ? this.config.maxFileResponseBytes
        : this.config.maxResponseBytes
    );
    try {
      if (!ACCEPTED_UPSTREAM_STATUSES.has(response.status)) {
        throw new AdapterRequestError(502, "upstream_status_rejected");
      }
      const parsed = parseStrictUtf8Json(responseBody);
      validateUpstreamPayload(
        route,
        response.status,
        parsed,
        this.config.maxFileBytes
      );
      if (this.config.upstreamResponseSigningKey) {
        const responseSignature = response.headers.get("x-signature") ?? "";
        const responseTimestamp = response.headers.get("x-timestamp") ?? "";
        const timestampNumber = Number(responseTimestamp);
        if (
          !isCoreTimestamp(responseTimestamp) ||
          Math.abs(Math.floor(Date.now() / 1_000) - timestampNumber) >
            this.config.signatureWindowSeconds ||
          !verifyCoreResponseSignature({
            status: response.status,
            bodyHash: sha256Hex(responseBody),
            requestSignature: outboundSignature,
            responseTimestamp,
            signature: responseSignature,
            key: this.config.upstreamResponseSigningKey
          })
        ) {
          throw new AdapterRequestError(502, "upstream_signature_rejected");
        }
      }
      return { status: response.status, body: Buffer.from(responseBody) };
    } catch (error) {
      if (error instanceof AdapterRequestError) {
        throw error;
      }
      throw new AdapterRequestError(502, "upstream_payload_rejected");
    } finally {
      responseBody.fill(0);
    }
  }

  private async upstreamHealthCheck(): Promise<boolean> {
    try {
      const response = await undiciFetch(this.config.upstreamHealthUrl, {
        method: "GET",
        headers: {
          accept: "application/json",
          "accept-encoding": "identity"
        },
        dispatcher: this.dispatcher,
        redirect: "error",
        signal: AbortSignal.timeout(Math.min(this.config.requestTimeoutMs, 3_000))
      }) as unknown as CoreFetchResponse;
      const body = await readBoundedCoreResponse(
        response,
        Math.min(this.config.maxResponseBytes, 16 * 1024)
      );
      try {
        parseStrictUtf8Json(body);
        return response.ok;
      } finally {
        body.fill(0);
      }
    } catch {
      return false;
    }
  }

  private logRequest(
    event: string,
    requestId: string,
    path: string,
    status: number,
    clientFingerprint: string
  ): void {
    this.logger({
      event,
      request_id: /^[A-Za-z0-9_-]{16,128}$/.test(requestId)
        ? requestId
        : "unavailable",
      path: safeLogPath(path),
      status,
      client_certificate: /^[a-f0-9]{64}$/.test(clientFingerprint)
        ? clientFingerprint.slice(0, 16)
        : "unavailable"
    });
  }
}

class AdapterRequestError extends Error {
  constructor(
    readonly status: number,
    readonly event: string,
    readonly publicCode = "core_adapter_rejected"
  ) {
    super(event);
    this.name = "AdapterRequestError";
  }
}

function assertAuthorizedClient(
  socket: TLSSocket,
  allowedFingerprints: ReadonlySet<string>
): string {
  if (!socket.authorized) {
    socket.destroy();
    throw new AdapterRequestError(401, "client_certificate_rejected");
  }
  const certificate = socket.getPeerCertificate();
  if (!certificate.raw) {
    socket.destroy();
    throw new AdapterRequestError(401, "client_certificate_rejected");
  }
  const fingerprint = crypto
    .createHash("sha256")
    .update(certificate.raw)
    .digest("hex");
  if (!allowedFingerprints.has(fingerprint)) {
    socket.destroy();
    throw new AdapterRequestError(401, "client_certificate_rejected");
  }
  return fingerprint;
}

function assertSingletonHeaders(request: IncomingMessage): void {
  const counts = new Map<string, number>();
  for (let index = 0; index < request.rawHeaders.length; index += 2) {
    const name = request.rawHeaders[index]?.toLowerCase() ?? "";
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  for (const name of SENSITIVE_SINGLETON_HEADERS) {
    if ((counts.get(name) ?? 0) > 1) {
      throw new AdapterRequestError(400, "duplicate_header_rejected");
    }
  }
}

function parseInboundUrl(request: IncomingMessage): URL {
  const raw = request.url ?? "";
  const host = headerValue(request.headers.host);
  if (
    !raw.startsWith("/") ||
    raw.startsWith("//") ||
    raw.includes("#") ||
    !/^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/.test(host)
  ) {
    throw new AdapterRequestError(400, "request_target_rejected");
  }
  return new URL(raw, `https://${host}`);
}

function validateTransportHeaders(
  headers: IncomingHttpHeaders,
  route: AdapterRoute,
  bodyLength: number
): void {
  if (
    headerValue(headers.accept) !== "application/json" ||
    headerValue(headers["accept-encoding"]) !== "identity"
  ) {
    throw new AdapterRequestError(400, "transport_header_rejected");
  }
  if (route.body !== "none") {
    if (headerValue(headers["content-type"]) !== "application/json" || bodyLength < 2) {
      throw new AdapterRequestError(400, "transport_header_rejected");
    }
  } else if (bodyLength !== 0 || headers["content-type"] !== undefined) {
    throw new AdapterRequestError(400, "transport_header_rejected");
  }
  const authorization = headerValue(headers.authorization);
  if (
    (route.bearer && !/^Bearer [\x21-\x7e]{8,4096}$/.test(authorization)) ||
    (!route.bearer && authorization !== "")
  ) {
    throw new AdapterRequestError(401, "request_authentication_failed");
  }
}

function assertInboundCredentials(
  headers: IncomingHttpHeaders,
  config: CoreAdapterConfig
): void {
  if (
    !timingSafeHeader(headers["x-api-key"], config.inboundApiKey) ||
    !timingSafeHeader(headers["x-api-secret"], config.inboundApiSecret)
  ) {
    throw new AdapterRequestError(401, "request_authentication_failed");
  }
}

function signingHeaders(headers: IncomingHttpHeaders): Record<string, string> {
  const result: Record<string, string> = {};
  for (const name of [
    "content-type",
    "accept",
    "host",
    "x-api-key",
    "x-api-secret",
    "x-api-username",
    "x-api-password",
    "x-api-license-code",
    "x-hardware-id",
    "x-gpu-hardware-id",
    "x-rageauth-client-ip",
    "x-request-id",
    "authorization"
  ]) {
    const value = headers[name];
    if (value !== undefined) {
      result[name] = headerValue(value);
    }
  }
  return result;
}

function authenticatedClientIp(
  headers: IncomingHttpHeaders
): string | undefined {
  const raw = headers["x-rageauth-client-ip"];
  if (raw === undefined) return undefined;
  const value = normalizeClientIp(headerValue(raw));
  if (!value) {
    throw new AdapterRequestError(400, "client_ip_rejected");
  }
  return value;
}

function validateRoutePayload(route: AdapterRoute, body: Buffer): void {
  if (route.body === "none") {
    if (body.length !== 0) {
      throw new AdapterRequestError(400, "request_payload_rejected");
    }
    return;
  }
  let parsed: unknown;
  try {
    parsed = parseStrictUtf8Json(body);
  } catch {
    throw new AdapterRequestError(400, "request_payload_rejected");
  }
  if (!isRecord(parsed)) {
    throw new AdapterRequestError(400, "request_payload_rejected");
  }
  if (route.body === "empty_object") {
    if (Object.keys(parsed).length !== 0) {
      throw new AdapterRequestError(400, "request_payload_rejected");
    }
    return;
  }
  if (route.body === "user_variable") {
    if (
      !hasExactKeys(parsed, ["value"]) ||
      !isValidUserVariableValue(parsed.value)
    ) {
      throw new AdapterRequestError(400, "request_payload_rejected");
    }
    return;
  }
  if (route.body === "legacy_identity_upgrade") {
    if (
      !hasExactKeys(parsed, [
        "gpu_hardware_id",
        "hardware_id",
        "legacy_gpu_hardware_id",
        "legacy_hardware_id"
      ]) ||
      typeof parsed.legacy_hardware_id !== "string" ||
      !/^hw_[0-9a-f]{64}$/.test(parsed.legacy_hardware_id) ||
      typeof parsed.legacy_gpu_hardware_id !== "string" ||
      !/^gpu_[0-9a-f]{64}$/.test(parsed.legacy_gpu_hardware_id) ||
      typeof parsed.hardware_id !== "string" ||
      !/^hw2_[0-9a-f]{64}$/.test(parsed.hardware_id) ||
      typeof parsed.gpu_hardware_id !== "string" ||
      !/^gpu2_[0-9a-f]{64}$/.test(parsed.gpu_hardware_id)
    ) {
      throw new AdapterRequestError(400, "request_payload_rejected");
    }
    return;
  }
  if (route.body === "v2_identity_upgrade") {
    if (
      !hasExactKeys(parsed, [
        "gpu_hardware_id",
        "hardware_id",
        "previous_hardware_id"
      ]) ||
      typeof parsed.previous_hardware_id !== "string" ||
      !/^hw2_[0-9a-f]{64}$/.test(parsed.previous_hardware_id) ||
      typeof parsed.hardware_id !== "string" ||
      !/^hw2_[0-9a-f]{64}$/.test(parsed.hardware_id) ||
      typeof parsed.gpu_hardware_id !== "string" ||
      !/^gpu2_[0-9a-f]{64}$/.test(parsed.gpu_hardware_id)
    ) {
      throw new AdapterRequestError(400, "request_payload_rejected");
    }
    return;
  }
  if (
    !hasExactKeys(parsed, ["credentials", "gpu_hardware_id", "hardware_id"]) ||
    !isRecord(parsed.credentials) ||
    !hasExactKeys(parsed.credentials, ["code"]) ||
    typeof parsed.credentials.code !== "string" ||
    parsed.credentials.code.length < 3 ||
    parsed.credentials.code.length > 256 ||
    !/^[A-Za-z0-9._~-]+$/.test(parsed.credentials.code) ||
    typeof parsed.hardware_id !== "string" ||
    !/^hw2_[0-9a-f]{64}$/.test(parsed.hardware_id) ||
    typeof parsed.gpu_hardware_id !== "string" ||
    !/^gpu2_[0-9a-f]{64}$/.test(parsed.gpu_hardware_id)
  ) {
    throw new AdapterRequestError(400, "request_payload_rejected");
  }
}

function validateUpstreamPayload(
  route: AdapterRoute,
  status: number,
  value: unknown,
  maxFileBytes: number
): void {
  if (status !== 200) {
    if (!isRecord(value)) {
      throw new AdapterRequestError(502, "upstream_schema_rejected");
    }
    for (const field of ["code", "error_code", "message"]) {
      const candidate = value[field];
      if (
        candidate !== undefined &&
        (
          typeof candidate !== "string" ||
          candidate.length > 1_024 ||
          /[\u0000-\u001f\u007f]/.test(candidate)
        )
      ) {
        throw new AdapterRequestError(502, "upstream_schema_rejected");
      }
    }
    if (
      value.detail !== undefined &&
      typeof value.detail !== "string" &&
      !isRecord(value.detail)
    ) {
      throw new AdapterRequestError(502, "upstream_schema_rejected");
    }
    return;
  }
  if (route.upstreamPath === "user_variables") {
    if (!Array.isArray(value) || value.length > 1_024) {
      throw new AdapterRequestError(502, "upstream_schema_rejected");
    }
    const names = new Set<string>();
    let aggregateBytes = 0;
    for (const item of value) {
      if (!isValidUserVariable(item)) {
        throw new AdapterRequestError(502, "upstream_schema_rejected");
      }
      if (names.has(item.name)) {
        throw new AdapterRequestError(502, "upstream_schema_rejected");
      }
      names.add(item.name);
      aggregateBytes += Buffer.byteLength(item.name + item.value, "utf8");
      if (aggregateBytes > 128 * 1024) {
        throw new AdapterRequestError(502, "upstream_schema_rejected");
      }
    }
    return;
  }
  if (!isRecord(value)) {
    throw new AdapterRequestError(502, "upstream_schema_rejected");
  }
  if (route.fileId) {
    validateContextFilePayload(value, route.fileId, maxFileBytes);
    return;
  }
  if (route.upstreamPath.startsWith("user_variables/")) {
    if (
      !isValidUserVariable(value) ||
      value.name !== route.userVariableName
    ) {
      throw new AdapterRequestError(502, "upstream_schema_rejected");
    }
    return;
  }
  if (route.upstreamPath === "auth/login" || route.upstreamPath === "auth/session/rotate") {
    if (!isOpaqueToken(value.session_token)) {
      throw new AdapterRequestError(502, "upstream_schema_rejected");
    }
    return;
  }
  if (route.upstreamPath === "app_context") {
    if (value.user === null) {
      return;
    }
    if (
      !isRecord(value.user) ||
      typeof value.user.id !== "string" ||
      value.user.id.length < 1 ||
      value.user.id.length > 256 ||
      !isRecord(value.user.membership) ||
      typeof value.user.membership.is_active !== "boolean"
    ) {
      throw new AdapterRequestError(502, "upstream_schema_rejected");
    }
    const membership = value.user.membership;
    if (
      membership.is_lifetime !== undefined &&
      typeof membership.is_lifetime !== "boolean"
    ) {
      throw new AdapterRequestError(502, "upstream_schema_rejected");
    }
    validateOptionalTimestamp(membership.active_until);
    return;
  }
  if (
    route.upstreamPath === "auth/upgrade_legacy_device_identity" ||
    route.upstreamPath === "auth/upgrade_v2_device_identity"
  ) {
    if (
      typeof value.success !== "boolean" ||
      typeof value.migrated !== "boolean" ||
      typeof value.device_id !== "string" ||
      !CANONICAL_UUID.test(value.device_id)
    ) {
      throw new AdapterRequestError(502, "upstream_schema_rejected");
    }
    return;
  }
  if (route.upstreamPath === "auth/session") {
    if (typeof value.valid !== "boolean") {
      throw new AdapterRequestError(502, "upstream_schema_rejected");
    }
    validateOptionalTimestamp(value.server_time);
    return;
  }
  if (
    route.upstreamPath === "auth/presence/offline" &&
    typeof value.success === "boolean"
  ) {
    validateOptionalTimestamp(value.disconnected_at);
    return;
  }
  throw new AdapterRequestError(502, "upstream_schema_rejected");
}

function validateContextFilePayload(
  value: Record<string, unknown>,
  fileId: string,
  maxFileBytes: number
): void {
  if (
    !hasExactKeys(value, [
      "data",
      "file_id",
      "mime_type",
      "name",
      "sha256",
      "size_bytes",
      "success"
    ]) ||
    value.success !== true ||
    value.file_id !== fileId ||
    !isSafeDisplayText(value.name, 1, 255, false) ||
    !isSafeDisplayText(value.mime_type, 1, 255, false) ||
    typeof value.sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(value.sha256) ||
    typeof value.size_bytes !== "number" ||
    !Number.isSafeInteger(value.size_bytes) ||
    value.size_bytes < 1 ||
    value.size_bytes > maxFileBytes ||
    typeof value.data !== "string" ||
    !/^[A-Za-z0-9_-]+$/.test(value.data)
  ) {
    throw new AdapterRequestError(502, "upstream_schema_rejected");
  }
  let decoded: Buffer | null = null;
  try {
    decoded = Buffer.from(value.data, "base64url");
    if (
      decoded.length !== value.size_bytes ||
      decoded.toString("base64url") !== value.data ||
      crypto.createHash("sha256").update(decoded).digest("hex") !== value.sha256
    ) {
      throw new AdapterRequestError(502, "upstream_schema_rejected");
    }
  } finally {
    decoded?.fill(0);
  }
}

function isValidUserVariableValue(value: unknown): value is string {
  return (
    typeof value === "string" &&
    Buffer.byteLength(value, "utf8") <= 4_096 &&
    (value.length === 0 || isSafeDisplayText(value, 1, 4_096, true))
  );
}

function isValidUserVariable(
  value: unknown
): value is { name: string; value: string } {
  return (
    isRecord(value) &&
    hasExactKeys(value, ["name", "value"]) &&
    isSafeUserVariableName(value.name) &&
    isValidUserVariableValue(value.value)
  );
}

function validateOptionalTimestamp(value: unknown): void {
  if (value === undefined || value === null) {
    return;
  }
  if (
    typeof value !== "string" ||
    value.length < 10 ||
    value.length > 64 ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value) ||
    !Number.isFinite(Date.parse(value))
  ) {
    throw new AdapterRequestError(502, "upstream_schema_rejected");
  }
}

function isOpaqueToken(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length >= 8 &&
    value.length <= 4_096 &&
    /^[\x21-\x7e]+$/.test(value)
  );
}

async function readBoundedRequest(
  request: IncomingMessage,
  maximumBytes: number
): Promise<Buffer> {
  const declared = request.headers["content-length"];
  if (declared !== undefined) {
    const length = Number(headerValue(declared));
    if (!Number.isSafeInteger(length) || length < 0 || length > maximumBytes) {
      request.destroy();
      throw new AdapterRequestError(413, "request_size_rejected");
    }
  }
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for await (const value of request) {
      const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
      total += chunk.length;
      if (total > maximumBytes) {
        request.destroy();
        throw new AdapterRequestError(413, "request_size_rejected");
      }
      chunks.push(Buffer.from(chunk));
    }
    return Buffer.concat(chunks, total);
  } finally {
    for (const chunk of chunks) {
      chunk.fill(0);
    }
  }
}

async function readBoundedCoreResponse(
  response: CoreFetchResponse,
  maximumBytes: number
): Promise<Buffer> {
  const encoding = (response.headers.get("content-encoding") ?? "")
    .trim()
    .toLowerCase();
  const contentType = response.headers.get("content-type") ?? "";
  if (
    (encoding && encoding !== "identity") ||
    !/^application\/(?:[a-z0-9!#$&^_.+-]+\+)?json(?:\s*;|$)/i.test(contentType)
  ) {
    await response.body?.cancel().catch(() => undefined);
    throw new AdapterRequestError(502, "upstream_transport_rejected");
  }
  const declared = response.headers.get("content-length");
  if (declared) {
    const length = Number(declared);
    if (!Number.isSafeInteger(length) || length < 1 || length > maximumBytes) {
      await response.body?.cancel().catch(() => undefined);
      throw new AdapterRequestError(502, "upstream_size_rejected");
    }
  }
  if (!response.body) {
    throw new AdapterRequestError(502, "upstream_payload_rejected");
  }
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  let completed = false;
  try {
    while (true) {
      const result = await reader.read();
      if (result.done) {
        break;
      }
      total += result.value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel().catch(() => undefined);
        throw new AdapterRequestError(502, "upstream_size_rejected");
      }
      chunks.push(Buffer.from(result.value));
    }
    if (total < 1) {
      throw new AdapterRequestError(502, "upstream_payload_rejected");
    }
    completed = true;
    return Buffer.concat(chunks, total);
  } finally {
    if (!completed) {
      await reader.cancel().catch(() => undefined);
    }
    reader.releaseLock();
    for (const chunk of chunks) {
      chunk.fill(0);
    }
  }
}

function sendSignedJson(
  response: ServerResponse,
  status: number,
  body: Buffer,
  requestSignature: CoreRequestSignatureContext,
  key: Buffer,
  requestId: string
): void {
  const timestamp = Math.floor(Date.now() / 1_000).toString();
  const signature = createCoreResponseSignature({
    status,
    bodyHash: sha256Hex(body),
    requestSignature,
    responseTimestamp: timestamp,
    key
  });
  response.setHeader("x-signature", signature);
  response.setHeader("x-timestamp", timestamp);
  sendBuffer(response, status, body, requestId);
}

function sendPlainJson(
  response: ServerResponse,
  status: number,
  body: Record<string, string>
): void {
  const bytes = Buffer.from(JSON.stringify(body), "utf8");
  try {
    sendBuffer(response, status, bytes, "");
  } finally {
    bytes.fill(0);
  }
}

function sendBuffer(
  response: ServerResponse,
  status: number,
  body: Buffer,
  requestId: string
): void {
  response.statusCode = status;
  response.setHeader("content-type", "application/json");
  response.setHeader("content-length", body.length.toString());
  response.setHeader("cache-control", "no-store");
  response.setHeader("x-content-type-options", "nosniff");
  if (/^[A-Za-z0-9_-]{16,128}$/.test(requestId)) {
    response.setHeader("x-request-id", requestId);
  }
  const output = Buffer.from(body);
  response.end(output, () => output.fill(0));
}

function normalizeAdapterError(error: unknown): {
  status: number;
  event: string;
  publicCode: string;
} {
  if (error instanceof AdapterRequestError) {
    return {
      status: error.status,
      event: error.event,
      publicCode: error.publicCode
    };
  }
  return {
    status: 502,
    event: "core_adapter_internal_error",
    publicCode: "core_adapter_unavailable"
  };
}

function parseRequestId(value: string | string[] | undefined): string {
  const parsed = headerValue(value);
  return /^[A-Za-z0-9_-]{16,128}$/.test(parsed) ? parsed : "unavailable";
}

function bearerToken(headers: IncomingHttpHeaders): string | null {
  const authorization = headerValue(headers.authorization);
  return authorization.startsWith("Bearer ")
    ? authorization.slice("Bearer ".length)
    : null;
}

function sessionInvalidResponse(): { status: number; body: Buffer } {
  return {
    status: 401,
    body: jsonBuffer({
      code: "session_invalid",
      message: "Invalid license or session."
    })
  };
}

function offlineSuccessResponse(): { status: number; body: Buffer } {
  return {
    status: 200,
    body: jsonBuffer({ success: true, disconnected_at: null })
  };
}

function jsonBuffer(value: Record<string, unknown>): Buffer {
  return Buffer.from(JSON.stringify(value), "utf8");
}

function headerValue(value: string | string[] | undefined): string {
  return typeof value === "string" ? value : "";
}

function timingSafeHeader(
  value: string | string[] | undefined,
  expected: Buffer
): boolean {
  const actual = Buffer.from(headerValue(value), "utf8");
  try {
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } finally {
    actual.fill(0);
  }
}

function hasRequestBody(request: IncomingMessage): boolean {
  const contentLength = request.headers["content-length"];
  return (
    request.headers["transfer-encoding"] !== undefined ||
    (contentLength !== undefined && headerValue(contentLength) !== "0")
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function hasExactKeys(
  value: Record<string, unknown>,
  keys: readonly string[]
): boolean {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length &&
    actual.every((key, index) => key === expected[index]);
}

function hardenServer(
  server: http.Server | https.Server,
  requestTimeoutMs: number
): void {
  server.headersTimeout = Math.min(requestTimeoutMs, 10_000);
  server.requestTimeout = requestTimeoutMs;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 32;
  server.maxRequestsPerSocket = 100;
  server.timeout = requestTimeoutMs;
}

function listen(
  server: http.Server | https.Server,
  port: number,
  host: string
): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.off("error", reject);
      resolve();
    });
  });
}

async function closeServer(server: http.Server | https.Server): Promise<void> {
  if (!server.listening) {
    return;
  }
  let timeout: NodeJS.Timeout | null = null;
  try {
    await Promise.race([
      new Promise<void>((resolve) => server.close(() => resolve())),
      new Promise<void>((resolve) => {
        timeout = setTimeout(() => {
          server.closeAllConnections();
          resolve();
        }, 5_000);
      })
    ]);
  } finally {
    if (timeout) {
      clearTimeout(timeout);
    }
  }
}

function wipeConfigSecrets(config: CoreAdapterConfig): void {
  for (const value of [
    config.inboundApiKey,
    config.inboundApiSecret,
    config.inboundRequestSigningKey,
    config.responseSigningKey,
    config.serverPrivateKey,
    config.upstreamApiKey,
    config.upstreamApiSecret,
    config.upstreamRequestSigningKey,
    config.upstreamResponseSigningKey,
    config.sessionIndexKey,
    config.sessionEncryptionKey,
    config.sessionRecordSigningKey
  ]) {
    value?.fill(0);
  }
  for (const pin of config.upstreamTlsPins) {
    pin.fill(0);
  }
}

function defaultLogger(record: Record<string, string | number | boolean>): void {
  console.log(JSON.stringify({
    timestamp: new Date().toISOString(),
    service: "rageauth-v2-core-adapter",
    ...record
  }));
}
