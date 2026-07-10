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
    async assertSessionAllowed(sessionToken) {
        const context = await this.getAppContext(sessionToken);
        if (!context.user?.id || !context.user.membership?.is_active) {
            throw authFailed();
        }
    }
    async getAppContext(sessionToken) {
        return this.request("/app_context", {
            method: "GET",
            bearerToken: sessionToken
        });
    }
    async request(path, options) {
        const url = new URL(path, ensureTrailingSlash(env.RAGEAUTH_BASE_URL));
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
            throw response.status === 401 || response.status === 403
                ? authFailed()
                : new AppError(502, "RageAuth validation failed.");
        }
        try {
            return (await response.json());
        }
        catch {
            throw new AppError(502, "RageAuth validation failed.");
        }
    }
    addOptionalRequestSignature(method, url, headers, body) {
        if (!env.RAGEAUTH_REQUEST_SIGNING_KEY) {
            return;
        }
        const timestamp = Math.floor(Date.now() / 1000).toString();
        const nonce = randomToken(16);
        headers.host = url.host;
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
        // Do not send a manually set Host header through fetch.
        delete headers.host;
    }
}
function ensureTrailingSlash(value) {
    return value.endsWith("/") ? value : `${value}/`;
}
