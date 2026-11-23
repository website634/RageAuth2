import { type PeerCertificate } from "node:tls";
import { Agent, fetch as undiciFetch } from "undici";
import { env, internalServiceTlsMaterial } from "../config/env.js";
import {
  getActiveClientIp,
  getActiveRequestId
} from "../middleware/requestContext.js";
import { AppError, authFailed } from "../utils/errors.js";
import {
  isSafeDisplayText,
  isSafeUserVariableName
} from "../utils/displayText.js";
import {
  createCoreRequestSignature,
  isCoreTimestamp,
  sha256Hex,
  verifyCoreResponseSignature,
  type CoreRequestSignatureContext
} from "../utils/coreSigning.js";
import { parseStrictUtf8Json } from "../utils/strictJson.js";
import { verifyCoreTlsIdentity } from "../utils/tlsPinning.js";

export { verifyCoreTlsIdentity } from "../utils/tlsPinning.js";

type CoreResponse = {
  ok: boolean;
  status: number;
  headers: {
    get(name: string): string | null;
  };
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

type CoreEndpoint = {
  baseUrl: URL;
  healthUrl: URL;
};

type CoreNetworkErrorMetadata = {
  upstream: "rageauth_core";
  error_category: string;
  error_name: string;
  cause_code: string;
};

type RageAuthLoginResponse = {
  session_token: string;
};

type RageAuthDeviceIdentityUpgradeResponse = {
  success: boolean;
  migrated: boolean;
  device_id: string;
};

type RageAuthMembership = {
  is_active: boolean;
  is_lifetime: boolean;
  active_until: string | null;
};

type RageAuthAppContext = {
  applicationId: string | null;
  user: {
    id: string;
    membership: RageAuthMembership;
  } | null;
};

type RageAuthContextVariable = {
  name: string;
  value: string;
};

type RageAuthContextFile = {
  id: string;
  name: string;
  mimeType: string;
  isEncrypted: boolean;
};

export type ContextFileDownloadInfo = {
  id: string;
  name: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  data: Buffer;
};

export type ClientContextInfo = {
  application: {
    id: string;
    name: string;
    variables: RageAuthContextVariable[];
    files: RageAuthContextFile[];
  };
  user: {
    id: string;
    username: string;
    membership: MembershipInfo;
  };
  serverTime: string;
};

export type UserVariableInfo = {
  name: string;
  value: string;
};

type RageAuthSessionResponse = {
  valid: boolean;
  server_time: string | null;
};

type RageAuthRotationResponse = {
  session_token: string;
};

type RageAuthOfflineResponse = {
  success: boolean;
  disconnected_at: string | null;
};

export type MembershipInfo = {
  isActive: boolean;
  isLifetime: boolean;
  activeUntil: string | null;
  remainingSeconds: number | null;
};

export type AuthenticatedCoreSession = {
  sessionToken: string;
  userId: string;
  membership: MembershipInfo;
};

export type CoreSessionBinding = {
  applicationId: string;
  userId: string;
};

export class RageAuthService {
  private readonly coreTlsPins: Buffer[];
  private readonly coreTlsMaterial: Buffer[];
  private readonly dispatcher: Agent | null;
  private readonly coreEndpoints: readonly CoreEndpoint[];
  private activeCoreIndex = 0;
  private healthProbe: Promise<boolean> | null = null;

  constructor() {
    this.coreEndpoints = [
      createCoreEndpoint(env.RAGEAUTH_BASE_URL, env.RAGEAUTH_HEALTH_URL),
      ...(env.RAGEAUTH_BACKUP_BASE_URL
        ? [
            createCoreEndpoint(
              env.RAGEAUTH_BACKUP_BASE_URL,
              env.RAGEAUTH_BACKUP_HEALTH_URL
            )
          ]
        : [])
    ];
    this.coreTlsPins = [
      env.RAGEAUTH_TLS_SPKI_SHA256_B64,
      env.RAGEAUTH_TLS_BACKUP_SPKI_SHA256_B64
    ]
      .filter(Boolean)
      .map((pin) => Buffer.from(pin, "base64"));
    const tlsMaterial = internalServiceTlsMaterial();
    this.coreTlsMaterial = [
      tlsMaterial.clientCertificate,
      tlsMaterial.clientPrivateKey,
      tlsMaterial.certificateAuthority
    ].filter((value): value is Buffer => value !== undefined);
    this.dispatcher =
      this.coreTlsPins.length > 0 || this.coreTlsMaterial.length > 0
        ? new Agent({
            connections: 4,
            pipelining: 1,
            allowH2: false,
            headersTimeout: env.RAGEAUTH_REQUEST_TIMEOUT_MS,
            bodyTimeout: env.RAGEAUTH_REQUEST_TIMEOUT_MS,
            maxHeaderSize: 16 * 1024,
            maxResponseSize: Math.max(
              env.RAGEAUTH_MAX_RESPONSE_BYTES,
              env.RAGEAUTH_FILE_MAX_RESPONSE_BYTES
            ),
            maxRequestsPerClient: 1_000,
            connect: {
              minVersion: "TLSv1.2",
              rejectUnauthorized: true,
              cert: tlsMaterial.clientCertificate,
              key: tlsMaterial.clientPrivateKey,
              ca: tlsMaterial.certificateAuthority,
              checkServerIdentity: (
                hostname: string,
                certificate: PeerCertificate
              ) => verifyCoreTlsIdentity(
                hostname,
                certificate,
                this.coreTlsPins
              )
            }
          })
        : null;
  }

  async close(): Promise<void> {
    await this.dispatcher?.close();
    for (const pin of this.coreTlsPins) {
      pin.fill(0);
    }
    for (const value of this.coreTlsMaterial) {
      value.fill(0);
    }
  }

  async healthCheck(): Promise<boolean> {
    if (this.healthProbe) {
      return await this.healthProbe;
    }
    const probe = this.probeCoreEndpoints();
    this.healthProbe = probe;
    try {
      return await probe;
    } finally {
      if (this.healthProbe === probe) {
        this.healthProbe = null;
      }
    }
  }

  async loginWithLicense(input: {
    license: string;
    hardwareId: string;
    canonicalHardwareId?: string;
    gpuHardwareId?: string;
    legacyHardwareId?: string;
    legacyGpuHardwareId?: string;
    expectedApplicationId?: string;
  }): Promise<AuthenticatedCoreSession> {
    const canonicalHardwareId = input.canonicalHardwareId ?? input.hardwareId;
    if (
      input.canonicalHardwareId !== undefined &&
      !/^hw2_[0-9a-f]{64}$/.test(canonicalHardwareId)
    ) {
      throw new Error("Canonical V2 hardware identity is invalid");
    }

    let identityError: unknown;
    try {
      return await this.openValidatedCoreSession({
        license: input.license,
        hardwareId: canonicalHardwareId,
        gpuHardwareId: input.gpuHardwareId
      }, input.expectedApplicationId);
    } catch (error) {
      identityError = error;
    }

    if (
      canonicalHardwareId !== input.hardwareId &&
      isHardwareIdentityMismatch(identityError)
    ) {
      try {
        const currentSession = await this.openValidatedCoreSession({
          license: input.license,
          hardwareId: input.hardwareId,
          gpuHardwareId: input.gpuHardwareId
        }, input.expectedApplicationId);
        return await this.upgradeCurrentV2Identity({
          license: input.license,
          session: currentSession,
          previousHardwareId: input.hardwareId,
          hardwareId: canonicalHardwareId,
          gpuHardwareId: input.gpuHardwareId,
          expectedApplicationId: input.expectedApplicationId
        });
      } catch (error) {
        identityError = error;
      }
    }

    if (
      !env.V2_LEGACY_IDENTITY_UPGRADE_ENABLED ||
      !isHardwareIdentityMismatch(identityError) ||
      !input.legacyHardwareId ||
      !input.legacyGpuHardwareId
    ) {
      throw identityError;
    }

    const legacySession = await this.openValidatedCoreSession({
      license: input.license,
      hardwareId: input.legacyHardwareId,
      gpuHardwareId: input.legacyGpuHardwareId
    }, input.expectedApplicationId);

    return await this.completeIdentityUpgrade({
      license: input.license,
      session: legacySession,
      hardwareId: canonicalHardwareId,
      gpuHardwareId: input.gpuHardwareId,
      expectedApplicationId: input.expectedApplicationId,
      path: "/auth/upgrade_legacy_device_identity",
      body: {
        legacy_hardware_id: input.legacyHardwareId,
        legacy_gpu_hardware_id: input.legacyGpuHardwareId,
        hardware_id: canonicalHardwareId,
        gpu_hardware_id: input.gpuHardwareId
      }
    });
  }

  private async upgradeCurrentV2Identity(input: {
    license: string;
    session: AuthenticatedCoreSession;
    previousHardwareId: string;
    hardwareId: string;
    gpuHardwareId?: string;
    expectedApplicationId?: string;
  }): Promise<AuthenticatedCoreSession> {
    if (!input.gpuHardwareId) {
      return input.session;
    }
    return await this.completeIdentityUpgrade({
      license: input.license,
      session: input.session,
      hardwareId: input.hardwareId,
      gpuHardwareId: input.gpuHardwareId,
      expectedApplicationId: input.expectedApplicationId,
      path: "/auth/upgrade_v2_device_identity",
      body: {
        previous_hardware_id: input.previousHardwareId,
        hardware_id: input.hardwareId,
        gpu_hardware_id: input.gpuHardwareId
      }
    });
  }

  private async completeIdentityUpgrade(input: {
    license: string;
    session: AuthenticatedCoreSession;
    hardwareId: string;
    gpuHardwareId?: string;
    expectedApplicationId?: string;
    path: string;
    body: Record<string, string | undefined>;
  }): Promise<AuthenticatedCoreSession> {
    try {
      const upgraded = parseDeviceIdentityUpgradeResponse(
        await this.request<unknown>(input.path, {
          method: "POST",
          bearerToken: input.session.sessionToken,
          body: input.body
        }),
        input.path
      );
      if (!upgraded.success) {
        throw invalidUpstreamSchema(input.path);
      }
      return input.session;
    } catch (upgradeError) {
      // If the core committed but its response was lost, a login with the new
      // canonical identity recovers without applying the migration twice.
      try {
        const recovered = await this.openValidatedCoreSession({
          license: input.license,
          hardwareId: input.hardwareId,
          gpuHardwareId: input.gpuHardwareId
        }, input.expectedApplicationId, input.session.userId);
        try {
          await this.markOffline(input.session.sessionToken);
        } catch {
          // The recovered canonical session is authoritative.
        }
        return recovered;
      } catch {
        if (isTransientIdentityUpgradeFailure(upgradeError)) {
          return input.session;
        }
        try {
          await this.markOffline(input.session.sessionToken);
        } catch {
          if (upgradeError instanceof AppError) {
            upgradeError.auditMetadata = {
              ...upgradeError.auditMetadata,
              partial_core_session_cleanup_failed: true
            };
          }
        }
        throw upgradeError;
      }
    }
  }

  private async openValidatedCoreSession(input: {
    license: string;
    hardwareId: string;
    gpuHardwareId?: string;
  }, expectedApplicationId?: string, expectedUserId?: string): Promise<AuthenticatedCoreSession> {
    const login = parseLoginResponse(
      await this.request<unknown>("/auth/login", {
        method: "POST",
        body: {
          credentials: { code: input.license },
          hardware_id: input.hardwareId,
          gpu_hardware_id: input.gpuHardwareId
        }
      }),
      "/auth/login"
    );

    let bindingRejected = false;
    try {
      const context = await this.getAppContext(login.session_token);
      const user = context.user;
      bindingRejected = (
        expectedApplicationId !== undefined && context.applicationId !== expectedApplicationId
      ) || (
        expectedUserId !== undefined && user?.id !== expectedUserId
      );
      if (bindingRejected) throw authFailed("session_invalid");
      if (!user) {
        throw authFailed();
      }
      assertActiveMembership(user.membership);
      return {
        sessionToken: login.session_token,
        userId: user.id,
        membership: toMembershipInfo(user.membership)
      };
    } catch (error) {
      try {
        // Do not change the state of a core session whose ownership failed verification.
        if (!bindingRejected) await this.markOffline(login.session_token);
      } catch {
        if (error instanceof AppError) {
          error.auditMetadata = {
            ...error.auditMetadata,
            partial_core_session_cleanup_failed: true
          };
        }
      }
      throw error;
    }
  }

  async getMembershipInfo(
    sessionToken: string,
    binding?: CoreSessionBinding
  ): Promise<MembershipInfo> {
    const context = await this.getAppContext(sessionToken);
    const membership = context.user?.membership;
    if (!context.user || !membership) {
      throw authFailed();
    }
    if (binding) assertCoreContextBinding(binding, context.applicationId, context.user.id);
    assertActiveMembership(membership);
    return toMembershipInfo(membership);
  }

  async assertSessionAllowed(sessionToken: string, binding?: CoreSessionBinding): Promise<void> {
    await this.getMembershipInfo(sessionToken, binding);
  }

  async getClientContext(
    sessionToken: string,
    binding?: CoreSessionBinding
  ): Promise<ClientContextInfo> {
    const context = parseClientAppContext(
      await this.request<unknown>("/app_context", {
        method: "GET",
        bearerToken: sessionToken
      }),
      "/app_context"
    );
    if (binding) assertCoreContextBinding(binding, context.application.id, context.user.id);
    assertActiveMembership(context.user.membership);
    return {
      application: context.application,
      user: {
        id: context.user.id,
        username: context.user.username,
        membership: toMembershipInfo(context.user.membership)
      },
      serverTime: context.serverTime
    };
  }

  async getContextFile(
    sessionToken: string,
    fileId: string
  ): Promise<ContextFileDownloadInfo> {
    if (!isCanonicalUuid(fileId)) {
      throw new AppError(400, "Invalid File ID.", "context_file_id_invalid");
    }
    const path = `/v2/files/${fileId}/content`;
    return parseContextFileContent(
      await this.request<unknown>(path, {
        method: "GET",
        bearerToken: sessionToken,
        maxResponseBytes: env.RAGEAUTH_FILE_MAX_RESPONSE_BYTES
      }),
      path,
      fileId
    );
  }

  async listUserVariables(sessionToken: string): Promise<UserVariableInfo[]> {
    return parseUserVariables(
      await this.request<unknown>("/user_variables", {
        method: "GET",
        bearerToken: sessionToken
      }),
      "/user_variables"
    );
  }

  async setUserVariable(
    sessionToken: string,
    name: string,
    value: string
  ): Promise<UserVariableInfo> {
    const path = `/user_variables/${encodeURIComponent(name)}`;
    return parseUserVariable(
      await this.request<unknown>(path, {
        method: "PUT",
        body: { value },
        bearerToken: sessionToken
      }),
      path
    );
  }

  async heartbeat(
    sessionToken: string,
    expectedUserId?: string
  ): Promise<{ serverTime: string | null }> {
    const rawResponse = await this.request<unknown>("/auth/session", {
      method: "GET",
      bearerToken: sessionToken
    });
    const response = parseSessionResponse(
      rawResponse,
      "/auth/session"
    );
    if (response.valid !== true) {
      throw authFailed("session_invalid");
    }
    if (expectedUserId !== undefined && (
      !isRecord(rawResponse) ||
      !isRecord(rawResponse.user) ||
      rawResponse.user.id !== expectedUserId
    )) {
      throw authFailed("session_invalid");
    }
    return { serverTime: response.server_time ?? null };
  }

  async rotateSession(sessionToken: string, binding?: CoreSessionBinding): Promise<string> {
    const response = parseRotationResponse(
      await this.request<unknown>(
        "/auth/session/rotate",
        {
          method: "POST",
          body: {},
          bearerToken: sessionToken
        }
      ),
      "/auth/session/rotate"
    );
    // A V2 replacement must be verified before it can be persisted or rebound
    // to the old gateway session by the caller's recovery path.
    if (binding) await this.assertSessionAllowed(response.session_token, binding);
    return response.session_token;
  }

  async markOffline(sessionToken: string): Promise<void> {
    const response = parseOfflineResponse(
      await this.request<unknown>(
        "/auth/presence/offline",
        {
          method: "POST",
          body: {},
          bearerToken: sessionToken
        }
      ),
      "/auth/presence/offline"
    );
    if (response.success !== true) {
      throw authFailed("session_invalid");
    }
  }

  private async getAppContext(sessionToken: string): Promise<RageAuthAppContext> {
    return parseAppContext(
      await this.request<unknown>("/app_context", {
        method: "GET",
        bearerToken: sessionToken
      }),
      "/app_context"
    );
  }

  private async request<T>(
    path: string,
    options: {
      method: "GET" | "POST" | "PUT";
      body?: unknown;
      bearerToken?: string;
      maxResponseBytes?: number;
    }
  ): Promise<T> {
    const body = options.body === undefined ? "" : JSON.stringify(options.body);
    const endpointOrder = this.coreEndpointOrder();
    for (let attempt = 0; attempt < endpointOrder.length; attempt += 1) {
      const endpointIndex = endpointOrder[attempt];
      if (endpointIndex === undefined) {
        break;
      }
      const endpoint = this.coreEndpoints[endpointIndex];
      if (!endpoint) {
        break;
      }
      const url = new URL(
        path.replace(/^\/+/, ""),
        ensureTrailingSlash(endpoint.baseUrl.toString())
      );
      const headers: Record<string, string> = {
        accept: "application/json",
        "accept-encoding": "identity",
        "x-api-key": env.RAGEAUTH_API_KEY,
        "x-api-secret": env.RAGEAUTH_API_SECRET
      };
      const requestId = getActiveRequestId();
      if (requestId) {
        headers["x-request-id"] = requestId;
      }
      const clientIp = getActiveClientIp();
      if (clientIp) {
        headers["x-rageauth-client-ip"] = clientIp;
      }
      if (options.body !== undefined) {
        headers["content-type"] = "application/json";
      }
      if (options.bearerToken) {
        headers.authorization = `Bearer ${options.bearerToken}`;
      }
      const requestSignature = this.addOptionalRequestSignature(
        options.method,
        url,
        headers,
        body
      );

      let response: CoreResponse;
      let boundedResponse: Awaited<ReturnType<typeof readBoundedJson>>;
      try {
        response = await this.fetch(url, {
          method: options.method,
          headers,
          body: options.body === undefined ? undefined : body,
          redirect: "error",
          signal: AbortSignal.timeout(env.RAGEAUTH_REQUEST_TIMEOUT_MS)
        });
        boundedResponse = await readBoundedJson(
          response,
          path,
          options.maxResponseBytes ?? env.RAGEAUTH_MAX_RESPONSE_BYTES
        );
      } catch (error) {
        if (error instanceof AppError) {
          throw error;
        }
        const metadata = classifyNetworkError(error);
        const backupIndex = endpointOrder[attempt + 1];
        if (
          backupIndex !== undefined &&
          canFailOverCoreRequest(path, options.method, metadata)
        ) {
          this.selectCoreEndpoint(backupIndex, metadata.error_category);
          continue;
        }
        throw new AppError(
          502,
          "RageAuth validation failed.",
          "network_error",
          undefined,
          metadata,
        );
      }
      this.verifyResponseSignature(
        response,
        boundedResponse.bodyHash,
        requestSignature,
        path
      );
      const responseBody = boundedResponse.body;
      if (!response.ok) {
        const failureCode = this.classifyFailure(
          responseBody,
          response.status,
          path
        );
        const auditMetadata = {
          upstream_status: response.status,
          upstream_path: path,
        };
        if (response.status === 404 && path.startsWith("/v2/files/")) {
          throw new AppError(
            404,
            "The requested application file does not exist.",
            "context_file_not_found",
            undefined,
            auditMetadata
          );
        }
        if (response.status === 413 && path.startsWith("/v2/files/")) {
          throw new AppError(
            413,
            "The requested application file exceeds the download limit.",
            "context_file_too_large",
            undefined,
            auditMetadata
          );
        }
        if (response.status === 401 || response.status === 403) {
          throw authFailed(failureCode, auditMetadata);
        }
        if (response.status === 423 && failureCode === "license_frozen") {
          throw new AppError(
            423,
            "License access is temporarily frozen.",
            failureCode,
            undefined,
            auditMetadata,
          );
        }
        throw new AppError(
          502,
          "RageAuth validation failed.",
          "rageauth_validation_failed",
          undefined,
          auditMetadata,
        );
      }

      this.activeCoreIndex = endpointIndex;
      return responseBody as T;
    }

    throw new AppError(
      502,
      "RageAuth validation failed.",
      "network_error"
    );
  }

  private async probeCoreEndpoints(): Promise<boolean> {
    const results = await Promise.all(
      this.coreEndpoints.map((endpoint) => this.probeCoreEndpoint(endpoint))
    );
    const selected = results[this.activeCoreIndex]
      ? this.activeCoreIndex
      : results.findIndex(Boolean);
    if (selected < 0) {
      return false;
    }
    this.selectCoreEndpoint(selected, "health_probe");
    return true;
  }

  private async probeCoreEndpoint(endpoint: CoreEndpoint): Promise<boolean> {
    try {
      const response = await this.fetch(endpoint.healthUrl, {
        method: "GET",
        headers: {
          accept: "application/json",
          "accept-encoding": "identity"
        },
        redirect: "error",
        signal: AbortSignal.timeout(
          Math.min(env.RAGEAUTH_REQUEST_TIMEOUT_MS, 3_000)
        )
      });
      await response.body?.cancel().catch(() => undefined);
      return response.ok;
    } catch {
      return false;
    }
  }

  private coreEndpointOrder(): number[] {
    if (this.coreEndpoints.length === 1) {
      return [0];
    }
    return [this.activeCoreIndex, this.activeCoreIndex === 0 ? 1 : 0];
  }

  private selectCoreEndpoint(index: number, reason: string): void {
    if (index === this.activeCoreIndex) {
      return;
    }
    console.warn(
      "RageAuth core endpoint failover",
      JSON.stringify({
        from: this.activeCoreIndex,
        to: index,
        reason
      })
    );
    this.activeCoreIndex = index;
  }

  private async fetch(
    url: URL,
    init: RequestInit
  ): Promise<CoreResponse> {
    if (!this.dispatcher) {
      return await globalThis.fetch(url, init) as CoreResponse;
    }
    return await undiciFetch(url, {
      ...init,
      dispatcher: this.dispatcher
    } as NonNullable<Parameters<typeof undiciFetch>[1]>) as unknown as
      CoreResponse;
  }

  private classifyFailure(
    body: unknown,
    status: number,
    path: string
  ): string {
    let detail = "";
    if (body && typeof body === "object") {
      const parsed = body as {
        detail?: unknown;
        code?: unknown;
        error_code?: unknown;
        message?: unknown;
      };
      const publicCode = normalizeFailureCode(parsed.code);
      if (publicCode) {
        return publicCode;
      }
      const errorCode = normalizeFailureCode(parsed.error_code);
      if (errorCode) {
        return errorCode;
      }
      if (typeof parsed.message === "string") {
        detail = parsed.message;
      }
      if (typeof parsed.detail === "string") {
        detail = parsed.detail;
      } else if (parsed.detail && typeof parsed.detail === "object") {
        const code = normalizeFailureCode(
          (parsed.detail as { code?: unknown }).code
        );
        if (code) {
          return code;
        }
        const message = (parsed.detail as { message?: unknown }).message;
        if (typeof message === "string") {
          detail = message;
        }
      }
    }

    if (path === "/auth/login" && status === 401) {
      const lowerDetail = detail.toLowerCase();
      if (lowerDetail.includes("gpu") && lowerDetail.includes("hardware")) {
        return "gpu_hwid_mismatch";
      }
      if (lowerDetail.includes("device") || lowerDetail.includes("hardware")) {
        return "hwid_mismatch";
      }
      if (
        lowerDetail.includes("license") &&
        (lowerDetail.includes("not found") ||
          lowerDetail.includes("invalid") ||
          lowerDetail.includes("unknown"))
      ) {
        return "license_not_found";
      }
      return "auth_failed";
    }
    if (status === 403) {
      return "license_inactive_or_banned";
    }
    return "auth_failed";
  }

  private addOptionalRequestSignature(
    method: string,
    url: URL,
    headers: Record<string, string>,
    body: string
  ): CoreRequestSignatureContext | null {
    if (!env.RAGEAUTH_REQUEST_SIGNING_KEY) {
      return null;
    }

    headers.host = env.RAGEAUTH_HOST_HEADER || url.host;
    const signingKey = Buffer.from(env.RAGEAUTH_REQUEST_SIGNING_KEY, "base64");
    let context: CoreRequestSignatureContext;
    try {
      context = createCoreRequestSignature({
        method,
        url,
        headers,
        body,
        key: signingKey
      });
    } finally {
      signingKey.fill(0);
    }
    headers["x-signature"] = context.signature;
    headers["x-timestamp"] = context.timestamp;
    headers["x-nonce"] = context.nonce;

    if (!env.RAGEAUTH_HOST_HEADER) {
      // Do not send a manually set Host header through fetch unless an internal
      // Docker route needs to preserve the public Authgate host.
      delete headers.host;
    }
    return context;
  }

  private verifyResponseSignature(
    response: CoreResponse,
    bodyHash: string,
    requestSignature: CoreRequestSignatureContext | null,
    path: string
  ): void {
    if (!env.RAGEAUTH_RESPONSE_SIGNING_KEY) {
      return;
    }
    const signature = response.headers.get("x-signature") ?? "";
    const timestamp = response.headers.get("x-timestamp") ?? "";
    const timestampNumber = Number(timestamp);
    if (
      !isCoreTimestamp(timestamp) ||
      Math.abs(Math.floor(Date.now() / 1000) - timestampNumber) >
        env.RAGEAUTH_RESPONSE_SIGNATURE_WINDOW_SECONDS
    ) {
      throw invalidResponseSignature(response, path, "headers");
    }

    const key = Buffer.from(
      env.RAGEAUTH_RESPONSE_SIGNING_KEY,
      "base64"
    );
    try {
      if (!verifyCoreResponseSignature({
        status: response.status,
        bodyHash,
        requestSignature,
        responseTimestamp: timestamp,
        signature,
        key
      })) {
        throw invalidResponseSignature(response, path, "signature");
      }
    } finally {
      key.fill(0);
    }
  }
}

function classifyNetworkError(
  error: unknown,
): CoreNetworkErrorMetadata {
  const candidate = error as {
    name?: unknown;
    cause?: { code?: unknown };
  };
  const errorName =
    typeof candidate?.name === "string" ? candidate.name.slice(0, 80) : "unknown";
  const causeCode =
    typeof candidate?.cause?.code === "string"
      ? candidate.cause.code.slice(0, 80)
      : "unknown";
  let category = "connection";
  if (errorName === "TimeoutError" || errorName === "AbortError") {
    category = "timeout";
  } else if (causeCode === "ENOTFOUND" || causeCode === "EAI_AGAIN") {
    category = "dns";
  } else if (causeCode === "ECONNREFUSED") {
    category = "connection_refused";
  } else if (causeCode === "ECONNRESET") {
    category = "connection_reset";
  } else if (causeCode.includes("TLS") || causeCode.includes("CERT")) {
    category = "tls";
  }
  return {
    upstream: "rageauth_core",
    error_category: category,
    error_name: errorName,
    cause_code: causeCode,
  };
}

function canFailOverCoreRequest(
  path: string,
  method: "GET" | "POST" | "PUT",
  metadata: CoreNetworkErrorMetadata
): boolean {
  if (method === "GET" || path !== "/auth/login") {
    return true;
  }
  return ["connection_refused", "dns"].includes(metadata.error_category);
}

function createCoreEndpoint(baseUrl: string, healthUrl: string): CoreEndpoint {
  return {
    baseUrl: new URL(baseUrl),
    healthUrl: healthUrl
      ? new URL(healthUrl)
      : new URL("/api/health", baseUrl)
  };
}

function ensureTrailingSlash(value: string): string {
  return value.endsWith("/") ? value : `${value}/`;
}

async function readBoundedJson(
  response: CoreResponse,
  path: string,
  maximumBytes: number
): Promise<{ body: unknown; bodyHash: string }> {
  const contentEncoding = (
    response.headers.get("content-encoding") ?? ""
  ).trim().toLowerCase();
  if (contentEncoding && contentEncoding !== "identity") {
    await response.body?.cancel().catch(() => undefined);
    throw invalidUpstreamResponse(response, path, "content_encoding");
  }
  const contentType = response.headers.get("content-type") ?? "";
  if (
    !/^application\/(?:[a-z0-9!#$&^_.+-]+\+)?json(?:\s*;|$)/i.test(
      contentType
    )
  ) {
    await response.body?.cancel().catch(() => undefined);
    throw invalidUpstreamResponse(response, path, "content_type");
  }

  const declaredLength = response.headers.get("content-length");
  if (declaredLength) {
    const length = Number(declaredLength);
    if (
      !Number.isSafeInteger(length) ||
      length < 0 ||
      length > maximumBytes
    ) {
      await response.body?.cancel().catch(() => undefined);
      throw invalidUpstreamResponse(response, path, "size");
    }
  }
  if (!response.body) {
    throw invalidUpstreamResponse(response, path, "empty");
  }

  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  let readCompleted = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel().catch(() => undefined);
        throw invalidUpstreamResponse(response, path, "size");
      }
      chunks.push(Buffer.from(value));
    }
    readCompleted = true;
  } finally {
    if (!readCompleted) {
      await reader.cancel().catch(() => undefined);
    }
    reader.releaseLock();
    if (!readCompleted) {
      for (const chunk of chunks) {
        chunk.fill(0);
      }
    }
  }

  const body = Buffer.concat(chunks, total);
  try {
    if (body.length === 0) {
      throw invalidUpstreamResponse(response, path, "empty");
    }
    return {
      body: parseStrictUtf8Json(body),
      bodyHash: sha256Hex(body)
    };
  } catch (error) {
    if (error instanceof AppError) {
      throw error;
    }
    throw invalidUpstreamResponse(response, path, "json");
  } finally {
    body.fill(0);
    for (const chunk of chunks) {
      chunk.fill(0);
    }
  }
}

function invalidResponseSignature(
  response: CoreResponse,
  path: string,
  reason: "headers" | "signature"
): AppError {
  return new AppError(
    502,
    "RageAuth validation failed.",
    "upstream_response_signature_invalid",
    undefined,
    {
      upstream_status: response.status,
      upstream_path: path,
      upstream_response_error: `response_signature_${reason}`
    }
  );
}

function invalidUpstreamResponse(
  response: CoreResponse,
  path: string,
  reason:
    | "content_encoding"
    | "content_type"
    | "size"
    | "empty"
    | "json"
    | "schema"
): AppError {
  return new AppError(
    502,
    "RageAuth validation failed.",
    reason === "size"
      ? "upstream_response_too_large"
      : "upstream_invalid_response",
    undefined,
    {
      upstream_status: response.status,
      upstream_path: path,
      upstream_response_error: reason,
      upstream_content_encoding:
        response.headers.get("content-encoding")?.slice(0, 80) ?? "identity",
      upstream_content_type:
        response.headers.get("content-type")?.slice(0, 120) ?? "unknown"
    }
  );
}

function calculateRemainingSeconds(activeUntil: string | null): number | null {
  if (!activeUntil) {
    return null;
  }
  const expiresAt = Date.parse(activeUntil);
  if (Number.isNaN(expiresAt)) {
    return null;
  }
  return Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
}

function toMembershipInfo(membership: RageAuthMembership): MembershipInfo {
  return {
    isActive: membership.is_active,
    isLifetime: membership.is_lifetime,
    activeUntil: membership.active_until,
    remainingSeconds: membership.is_lifetime
      ? null
      : calculateRemainingSeconds(membership.active_until)
  };
}

function parseLoginResponse(
  value: unknown,
  path: string
): RageAuthLoginResponse {
  if (!isRecord(value) || !isOpaqueToken(value.session_token)) {
    throw invalidUpstreamSchema(path);
  }
  return { session_token: value.session_token };
}

function parseDeviceIdentityUpgradeResponse(
  value: unknown,
  path: string
): RageAuthDeviceIdentityUpgradeResponse {
  if (
    !isRecord(value) ||
    typeof value.success !== "boolean" ||
    typeof value.migrated !== "boolean" ||
    typeof value.device_id !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
      value.device_id
    )
  ) {
    throw invalidUpstreamSchema(path);
  }
  return {
    success: value.success,
    migrated: value.migrated,
    device_id: value.device_id
  };
}

function parseRotationResponse(
  value: unknown,
  path: string
): RageAuthRotationResponse {
  if (!isRecord(value) || !isOpaqueToken(value.session_token)) {
    throw invalidUpstreamSchema(path);
  }
  return { session_token: value.session_token };
}

function parseAppContext(
  value: unknown,
  path: string
): RageAuthAppContext {
  if (!isRecord(value) || !Object.prototype.hasOwnProperty.call(value, "user")) {
    throw invalidUpstreamSchema(path);
  }
  const applicationId = isRecord(value.application) &&
    isBoundedIdentifier(value.application.id, 1, 128) ? value.application.id : null;
  if (value.user === null) return { applicationId, user: null };
  if (
    !isRecord(value.user) ||
    !isBoundedIdentifier(value.user.id, 1, 256) ||
    !isRecord(value.user.membership)
  ) {
    throw invalidUpstreamSchema(path);
  }

  const membership = value.user.membership;
  const isActive = membership.is_active;
  const isLifetime = membership.is_lifetime;
  if (
    typeof isActive !== "boolean" ||
    (isActive && typeof isLifetime !== "boolean") ||
    (
      isLifetime !== undefined &&
      typeof isLifetime !== "boolean"
    )
  ) {
    throw invalidUpstreamSchema(path);
  }
  const activeUntil = parseOptionalTimestamp(
    membership.active_until,
    path
  );
  return {
    applicationId,
    user: {
      id: value.user.id,
      membership: {
        is_active: isActive,
        is_lifetime: isLifetime === true,
        active_until: activeUntil
      }
    }
  };
}

function assertCoreContextBinding(
  binding: CoreSessionBinding,
  applicationId: string | null,
  userId: string
): void {
  if (binding.applicationId !== applicationId || binding.userId !== userId) {
    throw authFailed("session_invalid");
  }
}

function parseClientAppContext(
  value: unknown,
  path: string
): {
  application: ClientContextInfo["application"];
  user: {
    id: string;
    username: string;
    membership: RageAuthMembership;
  };
  serverTime: string;
} {
  if (
    !isRecord(value) ||
    !isRecord(value.application) ||
    !isRecord(value.user) ||
    !Array.isArray(value.application.variables) ||
    !Array.isArray(value.application.files) ||
    value.application.variables.length > 1_024 ||
    value.application.files.length > 4_096 ||
    !isBoundedIdentifier(value.application.id, 1, 128) ||
    !isBoundedIdentifier(value.application.name, 1, 255) ||
    !isBoundedIdentifier(value.user.id, 1, 128) ||
    !isBoundedIdentifier(value.user.username, 1, 255) ||
    !isRecord(value.user.membership)
  ) {
    throw invalidUpstreamSchema(path);
  }

  const variables = value.application.variables.map((item) => {
    if (
      !isRecord(item) ||
      !isBoundedIdentifier(item.name, 1, 255) ||
      !isBoundedIdentifier(item.value, 0, 65_536)
    ) {
      throw invalidUpstreamSchema(path);
    }
    return { name: item.name, value: item.value };
  });
  const files = value.application.files.map((item) => {
    if (
      !isRecord(item) ||
      !isCanonicalUuid(item.id) ||
      !isBoundedIdentifier(item.name, 1, 255) ||
      !isBoundedIdentifier(item.mime_type, 1, 255) ||
      typeof item.is_encrypted !== "boolean"
    ) {
      throw invalidUpstreamSchema(path);
    }
    return {
      id: item.id,
      name: item.name,
      mimeType: item.mime_type,
      isEncrypted: item.is_encrypted
    };
  });
  const membership = value.user.membership;
  if (
    typeof membership.is_active !== "boolean" ||
    typeof membership.is_lifetime !== "boolean"
  ) {
    throw invalidUpstreamSchema(path);
  }
  const activeUntil = parseOptionalTimestamp(membership.active_until, path);
  const serverTime = parseOptionalTimestamp(value.server_time, path);
  if (!serverTime) {
    throw invalidUpstreamSchema(path);
  }
  return {
    application: {
      id: value.application.id,
      name: value.application.name,
      variables,
      files
    },
    user: {
      id: value.user.id,
      username: value.user.username,
      membership: {
        is_active: membership.is_active,
        is_lifetime: membership.is_lifetime,
        active_until: activeUntil
      }
    },
    serverTime
  };
}

function parseContextFileContent(
  value: unknown,
  path: string,
  expectedFileId: string
): ContextFileDownloadInfo {
  if (
    !isRecord(value) ||
    !hasExactRecordKeys(value, [
      "data",
      "file_id",
      "mime_type",
      "name",
      "sha256",
      "size_bytes",
      "success"
    ]) ||
    value.success !== true ||
    value.file_id !== expectedFileId ||
    !isSafeDisplayText(value.name, 1, 255, false) ||
    !isSafeDisplayText(value.mime_type, 1, 255, false) ||
    typeof value.size_bytes !== "number" ||
    !Number.isSafeInteger(value.size_bytes) ||
    value.size_bytes < 1 ||
    value.size_bytes > env.V2_CONTEXT_FILE_MAX_BYTES ||
    typeof value.sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(value.sha256) ||
    typeof value.data !== "string" ||
    !/^[A-Za-z0-9_-]+$/.test(value.data)
  ) {
    throw invalidUpstreamSchema(path);
  }

  let decoded: Buffer | null = Buffer.from(value.data, "base64url");
  try {
    if (
      decoded.length !== value.size_bytes ||
      decoded.toString("base64url") !== value.data ||
      sha256Hex(decoded) !== value.sha256
    ) {
      throw invalidUpstreamSchema(path);
    }
    const result: ContextFileDownloadInfo = {
      id: expectedFileId,
      name: value.name,
      mimeType: value.mime_type,
      sizeBytes: value.size_bytes,
      sha256: value.sha256,
      data: decoded
    };
    decoded = null;
    return result;
  } finally {
    decoded?.fill(0);
  }
}

function parseUserVariables(
  value: unknown,
  path: string
): UserVariableInfo[] {
  if (!Array.isArray(value) || value.length > 1_024) {
    throw invalidUpstreamSchema(path);
  }
  const parsed = value.map((item) => parseUserVariable(item, path));
  const names = new Set(parsed.map((item) => item.name));
  const aggregateBytes = parsed.reduce(
    (total, item) => total + Buffer.byteLength(item.name + item.value, "utf8"),
    0
  );
  if (names.size !== parsed.length || aggregateBytes > 128 * 1024) {
    throw invalidUpstreamSchema(path);
  }
  return parsed;
}

function parseUserVariable(
  value: unknown,
  path: string
): UserVariableInfo {
  if (
    !isRecord(value) ||
    Object.keys(value).length !== 2 ||
    !Object.prototype.hasOwnProperty.call(value, "name") ||
    !Object.prototype.hasOwnProperty.call(value, "value") ||
    !isSafeUserVariableName(value.name) ||
    typeof value.value !== "string" ||
    Buffer.byteLength(value.value, "utf8") > 4_096 ||
    (
      value.value.length > 0 &&
      !isSafeDisplayText(value.value, 1, 4_096, true)
    )
  ) {
    throw invalidUpstreamSchema(path);
  }
  return { name: value.name, value: value.value };
}

function parseSessionResponse(
  value: unknown,
  path: string
): RageAuthSessionResponse {
  if (!isRecord(value) || typeof value.valid !== "boolean") {
    throw invalidUpstreamSchema(path);
  }
  return {
    valid: value.valid,
    server_time: parseOptionalTimestamp(value.server_time, path)
  };
}

function parseOfflineResponse(
  value: unknown,
  path: string
): RageAuthOfflineResponse {
  if (!isRecord(value) || typeof value.success !== "boolean") {
    throw invalidUpstreamSchema(path);
  }
  return {
    success: value.success,
    disconnected_at: parseOptionalTimestamp(value.disconnected_at, path)
  };
}

function assertActiveMembership(
  membership: RageAuthMembership
): void {
  if (!membership.is_active) {
    throw authFailed();
  }
  if (membership.is_lifetime) {
    return;
  }
  if (!membership.active_until) {
    throw invalidUpstreamSchema("/app_context");
  }
  const expiry = Date.parse(membership.active_until);
  if (!Number.isFinite(expiry)) {
    throw invalidUpstreamSchema("/app_context");
  }
  if (expiry <= Date.now()) {
    throw authFailed("inactive_membership");
  }
}

function parseOptionalTimestamp(
  value: unknown,
  path: string
): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  const parsed = typeof value === "string" ? Date.parse(value) : Number.NaN;
  if (
    typeof value !== "string" ||
    value.length < 10 ||
    value.length > 64 ||
    /[\u0000-\u001f\u007f]/.test(value) ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(
      value
    ) ||
    !Number.isFinite(parsed)
  ) {
    throw invalidUpstreamSchema(path);
  }
  return new Date(parsed).toISOString();
}

function isHardwareIdentityMismatch(error: unknown): error is AppError {
  return error instanceof AppError &&
    (error.publicCode === "hwid_mismatch" ||
      error.publicCode === "gpu_hwid_mismatch");
}

function isTransientIdentityUpgradeFailure(error: unknown): error is AppError {
  return error instanceof AppError &&
    (
      error.publicCode === "network_error" ||
      error.publicCode === "dependency_unavailable" ||
      error.publicCode === "rageauth_validation_failed"
    );
}

function normalizeFailureCode(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const normalized = value.toLowerCase();
  if (!/^[a-z][a-z0-9_]{0,79}$/.test(normalized)) {
    return null;
  }
  return CORE_FAILURE_CODE_ALIASES[normalized] ?? null;
}

const CORE_FAILURE_CODE_ALIASES: Readonly<Record<string, string>> =
  Object.freeze({
    auth_failed: "auth_failed",
    invalid_license: "license_not_found",
    license_invalid: "license_not_found",
    license_not_found: "license_not_found",
    application_mismatch: "license_not_found",
    hwid_mismatch: "hwid_mismatch",
    gpu_hwid_mismatch: "gpu_hwid_mismatch",
    inactive_membership: "inactive_membership",
    membership_inactive: "inactive_membership",
    license_inactive: "license_inactive_or_banned",
    license_banned: "license_inactive_or_banned",
    license_inactive_or_banned: "license_inactive_or_banned",
    license_frozen: "license_frozen",
    session_invalid: "session_invalid",
    session_expired: "session_invalid",
    session_revoked: "session_invalid"
  });

function isOpaqueToken(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length >= 8 &&
    value.length <= 4_096 &&
    /^[\x21-\x7e]+$/.test(value)
  );
}

function isBoundedIdentifier(
  value: unknown,
  minLength: number,
  maxLength: number
): value is string {
  return (
    typeof value === "string" &&
    value.length >= minLength &&
    value.length <= maxLength &&
    !/[\u0000-\u001f\u007f]/.test(value)
  );
}

function isCanonicalUuid(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
      value
    )
  );
}

function hasExactRecordKeys(
  value: Record<string, unknown>,
  expected: readonly string[]
): boolean {
  const actual = Object.keys(value).sort();
  return (
    actual.length === expected.length &&
    actual.every((key, index) => key === expected[index])
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function invalidUpstreamSchema(path: string): AppError {
  return new AppError(
    502,
    "RageAuth validation failed.",
    "upstream_invalid_response",
    undefined,
    {
      upstream_path: path,
      upstream_response_error: "schema"
    }
  );
}
