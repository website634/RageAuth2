import { env } from "../config/env.js";
import { AppError, authFailed } from "../utils/errors.js";
import { hmacSha256Base64Url, randomToken, sha256Hex } from "../utils/crypto.js";
export class RageAuthService {
    async loginWithLicense(input) {
        const login = await this.request("/auth/login", {
            method: "POST",
            body: {
                credentials: { code: input.license },
                hardware_id: input.hardwareId,
                gpu_hardware_id: input.gpuHardwareId
            }
        });
        if (!login.session_token) {
            throw authFailed();
        }
        const context = await this.getAppContext(login.session_token);
        const user = context.user;
        if (!user?.id || !user.membership?.is_active) {
            throw authFailed();
        }
        return { sessionToken: login.session_token, userId: user.id };
    }
    async getMembershipInfo(sessionToken) {
        const context = await this.getAppContext(sessionToken);
        const membership = context.user?.membership;
        if (!context.user?.id || !membership?.is_active) {
            throw authFailed();
        }
        return {
            isActive: membership.is_active === true,
            isLifetime: membership.is_lifetime === true,
            activeUntil: membership.active_until ?? null,
            remainingSeconds: calculateRemainingSeconds(membership.active_until ?? null)
        };
    }
    async assertSessionAllowed(sessionToken) {
        await this.getMembershipInfo(sessionToken);
    }
    async heartbeat(sessionToken) {
        const response = await this.request("/auth/session", {
            method: "GET",
            bearerToken: sessionToken
        });
        if (response.valid !== true) {
            throw authFailed("session_invalid");
        }
        return { serverTime: response.server_time ?? null };
    }
    async markOffline(sessionToken) {
        const response = await this.request("/auth/presence/offline", {
            method: "POST",
            body: {},
            bearerToken: sessionToken
        });
        if (response.success !== true) {
            throw authFailed("session_invalid");
        }
    }
    async getAppContext(sessionToken) {
        return this.request("/app_context", {
            method: "GET",
            bearerToken: sessionToken
        });
    }
    async request(path, options) {
        const url = new URL(path.replace(/^\/+/, ""), ensureTrailingSlash(env.RAGEAUTH_BASE_URL));
        const body = options.body === undefined ? "" : JSON.stringify(options.body);
        const headers = {
            accept: "application/json",
            "x-api-key": env.RAGEAUTH_API_KEY,
            "x-api-secret": env.RAGEAUTH_API_SECRET
        };
        if (options.body !== undefined) {
            headers["content-type"] = "application/json";
        }
        if (options.bearerToken) {
            headers.authorization = `Bearer ${options.bearerToken}`;
        }
        this.addOptionalRequestSignature(options.method, url, headers, body);
        let response;
        try {
            response = await fetch(url, {
                method: options.method,
                headers,
                body: options.body === undefined ? undefined : body,
                signal: AbortSignal.timeout(env.RAGEAUTH_REQUEST_TIMEOUT_MS)
            });
        }
        catch {
            throw new AppError(502, "RageAuth validation failed.");
        }
        if (!response.ok) {
            const failureCode = await this.classifyFailure(response, path);
            throw response.status === 401 || response.status === 403
                ? authFailed(failureCode)
                : new AppError(502, "RageAuth validation failed.", "rageauth_validation_failed");
        }
        try {
            return (await response.json());
        }
        catch {
            throw new AppError(502, "RageAuth validation failed.");
        }
    }
    async classifyFailure(response, path) {
        let detail = "";
        try {
            const body = await response.clone().json();
            if (typeof body.code === "string") {
                return body.code;
            }
            if (typeof body.detail === "string") {
                detail = body.detail;
            }
            else if (body.detail && typeof body.detail === "object") {
                const code = body.detail.code;
                if (typeof code === "string") {
                    return code;
                }
                const message = body.detail.message;
                if (typeof message === "string") {
                    detail = message;
                }
            }
        }
        catch {
            // Keep a stable public code even if RageAuth returns an empty/non-JSON body.
        }
        if (path === "/auth/login" && response.status === 401) {
            const lowerDetail = detail.toLowerCase();
            if (lowerDetail.includes("device") || lowerDetail.includes("hardware")) {
                return "hwid_mismatch";
            }
            return "license_not_found";
        }
        if (response.status === 403) {
            return "license_inactive_or_banned";
        }
        return "auth_failed";
    }
    addOptionalRequestSignature(method, url, headers, body) {
        if (!env.RAGEAUTH_REQUEST_SIGNING_KEY) {
            return;
        }
        const timestamp = Math.floor(Date.now() / 1000).toString();
        const nonce = randomToken(16);
        headers.host = env.RAGEAUTH_HOST_HEADER || url.host;
        const signedHeaderNames = new Set([
            "content-type",
            "accept",
            "host",
            "x-api-key",
            "x-api-secret",
            "x-api-license-code",
            "x-hardware-id",
            "x-gpu-hardware-id",
            "authorization"
        ]);
        const sortedHeaders = Object.entries(headers)
            .map(([key, value]) => [key.toLowerCase(), value])
            .filter(([key]) => signedHeaderNames.has(key))
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([key, value]) => `${key}:${value}`)
            .join("\n");
        const queryString = [...url.searchParams.entries()]
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
            .join("&");
        const canonical = [
            method.toUpperCase(),
            encodeURI(url.pathname),
            queryString,
            sortedHeaders,
            sha256Hex(body),
            timestamp,
            nonce
        ].join("\n");
        const signingKey = Buffer.from(env.RAGEAUTH_REQUEST_SIGNING_KEY, "base64");
        const signature = hmacSha256Base64Url(signingKey, canonical);
        headers["x-signature"] = `v1,hmac-sha256,${signature}`;
        headers["x-timestamp"] = timestamp;
        headers["x-nonce"] = nonce;
        if (!env.RAGEAUTH_HOST_HEADER) {
            // Do not send a manually set Host header through fetch unless an internal
            // Docker route needs to preserve the public Authgate host.
            delete headers.host;
        }
    }
}
function ensureTrailingSlash(value) {
    return value.endsWith("/") ? value : `${value}/`;
}
function calculateRemainingSeconds(activeUntil) {
    if (!activeUntil) {
        return null;
    }
    const expiresAt = Date.parse(activeUntil);
    if (Number.isNaN(expiresAt)) {
        return null;
    }
    return Math.max(0, Math.floor((expiresAt - Date.now()) / 1000));
}
