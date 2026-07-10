import { Router } from "express";
import { allowedLoaderVersions } from "../config/env.js";
import { loginHwidRateLimit, loginIpRateLimit } from "../middleware/rateLimit.js";
import { sessionProofFailureCode, verifySessionProof } from "../middleware/sessionProof.js";
import { isLoaderInUpdateMode, loaderUpdatePayload } from "../services/loaderStatus.service.js";
import { AppError, getClientIp } from "../utils/errors.js";
import { decryptSessionRequestBody, sendEncryptedSessionJson } from "../utils/secureEnvelope.js";
import { loginSchema } from "../validators/auth.validators.js";
export function authRoutes(deps) {
    const router = Router();
    router.post("/login", loginIpRateLimit(deps.securityEventService), loginHwidRateLimit(deps.securityEventService), async (req, res, next) => {
        try {
            const input = loginSchema.parse(req.body);
            if (!allowedLoaderVersions.has(input.loader_version)) {
                throw new AppError(403, "Loader version is not allowed.", "loader_version_not_allowed");
            }
            const loaderStatus = await deps.loaderStatusService.getStatus();
            if (isLoaderInUpdateMode(loaderStatus)) {
                deps.securityEventService.recordFromRequest(req, {
                    type: "loader_update_block",
                    severity: "info",
                    code: "loader_update_required",
                    message: "Login blocked by loader update mode."
                });
                res.status(423).json(loaderUpdatePayload(loaderStatus));
                return;
            }
            const rageAuthSession = await deps.rageAuthService.loginWithLicense({
                license: input.license,
                hardwareId: input.hardware_id,
                gpuHardwareId: input.gpu_hardware_id
            });
            const backendSession = await deps.sessionService.createSession({
                rageAuthUserId: rageAuthSession.userId,
                hardwareId: input.hardware_id,
                gpuHardwareId: input.gpu_hardware_id,
                rageAuthSessionToken: rageAuthSession.sessionToken,
                loaderVersion: input.loader_version,
                ipAddress: getClientIp(req)
            });
            res.json({
                success: true,
                session: backendSession.rawToken,
                proof_key: backendSession.proofKey,
                expires_in: backendSession.expiresIn,
                expires_at: backendSession.session.expiresAt.toISOString()
            });
        }
        catch (error) {
            recordAppError(deps.securityEventService, req, error, "login_rejected");
            next(error);
        }
    });
    router.post("/session", async (req, res, next) => {
        try {
            const authorization = req.header("authorization") ?? "";
            const match = authorization.match(/^Bearer ([A-Za-z0-9_-]+)$/);
            if (!match) {
                throw new AppError(401, "Invalid license or session.", "session_missing");
            }
            const tokenValidation = await deps.sessionService.validateSessionTokenDetailed(match[1]);
            if (!tokenValidation.session) {
                throw new AppError(401, "Invalid license or session.", sessionFailureCode(tokenValidation.failure));
            }
            const session = tokenValidation.session;
            const proof = await verifySessionProof({
                req,
                sessionService: deps.sessionService,
                session,
                rawToken: match[1]
            });
            if (!proof.ok) {
                deps.securityEventService.recordFromRequest(req, {
                    type: "session_rejected",
                    code: sessionProofFailureCode(proof.failure),
                    message: "Session proof validation failed.",
                    sessionToken: match[1]
                });
                throw new AppError(401, "Invalid license or session.", sessionProofFailureCode(proof.failure));
            }
            try {
                req.body = decryptSessionRequestBody({
                    req,
                    sessionService: deps.sessionService,
                    session,
                    rawToken: match[1]
                });
            }
            catch (error) {
                recordAppError(deps.securityEventService, req, error, "payload_rejected", match[1]);
                throw error;
            }
            const input = loginSchema
                .pick({
                hardware_id: true,
                gpu_hardware_id: true,
                loader_version: true
            })
                .parse(req.body);
            const binding = deps.sessionService.validateSessionBindingDetailed(session, {
                hardwareId: input.hardware_id,
                gpuHardwareId: input.gpu_hardware_id,
                loaderVersion: input.loader_version
            });
            if (!binding.session) {
                deps.securityEventService.recordFromRequest(req, {
                    type: "session_rejected",
                    code: sessionFailureCode(binding.failure),
                    message: "Session binding validation failed.",
                    hardwareId: input.hardware_id,
                    gpuHardwareId: input.gpu_hardware_id,
                    loaderVersion: input.loader_version,
                    sessionToken: match[1]
                });
                throw new AppError(401, "Invalid license or session.", sessionFailureCode(binding.failure));
            }
            const loaderStatus = await deps.loaderStatusService.getStatus();
            if (isLoaderInUpdateMode(loaderStatus)) {
                deps.securityEventService.recordFromRequest(req, {
                    type: "loader_update_block",
                    severity: "info",
                    code: "loader_update_required",
                    message: "Session check blocked by loader update mode.",
                    sessionToken: match[1]
                });
                sendEncryptedSessionJson({
                    req,
                    res,
                    sessionService: deps.sessionService,
                    session,
                    rawToken: match[1],
                    body: loaderUpdatePayload(loaderStatus),
                    statusCode: 423
                });
                return;
            }
            const rageAuthToken = deps.sessionService.getRageAuthSessionToken(session);
            const membership = await deps.rageAuthService.getMembershipInfo(rageAuthToken);
            sendEncryptedSessionJson({
                req,
                res,
                sessionService: deps.sessionService,
                session,
                rawToken: match[1],
                body: {
                    success: true,
                    user_id: session.rageAuthUserId,
                    expires_at: session.expiresAt.toISOString(),
                    membership: {
                        is_active: membership.isActive,
                        is_lifetime: membership.isLifetime,
                        active_until: membership.activeUntil,
                        remaining_seconds: membership.remainingSeconds
                    }
                }
            });
        }
        catch (error) {
            next(error);
        }
    });
    router.post("/rotate", async (req, res, next) => {
        try {
            const authorization = req.header("authorization") ?? "";
            const match = authorization.match(/^Bearer ([A-Za-z0-9_-]+)$/);
            if (!match) {
                throw new AppError(401, "Invalid license or session.", "session_missing");
            }
            const tokenValidation = await deps.sessionService.validateSessionTokenDetailed(match[1]);
            if (!tokenValidation.session) {
                throw new AppError(401, "Invalid license or session.", sessionFailureCode(tokenValidation.failure));
            }
            const session = tokenValidation.session;
            const proof = await verifySessionProof({
                req,
                sessionService: deps.sessionService,
                session,
                rawToken: match[1]
            });
            if (!proof.ok) {
                deps.securityEventService.recordFromRequest(req, {
                    type: "session_rejected",
                    code: sessionProofFailureCode(proof.failure),
                    message: "Session rotation proof validation failed.",
                    sessionToken: match[1]
                });
                throw new AppError(401, "Invalid license or session.", sessionProofFailureCode(proof.failure));
            }
            try {
                req.body = decryptSessionRequestBody({
                    req,
                    sessionService: deps.sessionService,
                    session,
                    rawToken: match[1]
                });
            }
            catch (error) {
                recordAppError(deps.securityEventService, req, error, "payload_rejected", match[1]);
                throw error;
            }
            const input = loginSchema
                .pick({
                hardware_id: true,
                gpu_hardware_id: true,
                loader_version: true
            })
                .parse(req.body);
            const binding = deps.sessionService.validateSessionBindingDetailed(session, {
                hardwareId: input.hardware_id,
                gpuHardwareId: input.gpu_hardware_id,
                loaderVersion: input.loader_version
            });
            if (!binding.session) {
                deps.securityEventService.recordFromRequest(req, {
                    type: "session_rejected",
                    code: sessionFailureCode(binding.failure),
                    message: "Session rotation binding validation failed.",
                    hardwareId: input.hardware_id,
                    gpuHardwareId: input.gpu_hardware_id,
                    loaderVersion: input.loader_version,
                    sessionToken: match[1]
                });
                throw new AppError(401, "Invalid license or session.", sessionFailureCode(binding.failure));
            }
            const loaderStatus = await deps.loaderStatusService.getStatus();
            if (isLoaderInUpdateMode(loaderStatus)) {
                deps.securityEventService.recordFromRequest(req, {
                    type: "loader_update_block",
                    severity: "info",
                    code: "loader_update_required",
                    message: "Session rotation blocked by loader update mode.",
                    sessionToken: match[1]
                });
                sendEncryptedSessionJson({
                    req,
                    res,
                    sessionService: deps.sessionService,
                    session,
                    rawToken: match[1],
                    body: loaderUpdatePayload(loaderStatus),
                    statusCode: 423
                });
                return;
            }
            const rageAuthToken = deps.sessionService.getRageAuthSessionToken(session);
            await deps.rageAuthService.assertSessionAllowed(rageAuthToken);
            const rotationTtlSeconds = Math.max(30, Math.ceil((session.expiresAt.getTime() - Date.now()) / 1000));
            const rotationStarted = await deps.sessionService.beginRotation(session, rotationTtlSeconds);
            if (!rotationStarted) {
                throw new AppError(409, "Session rotation is already in progress.", "session_rotation_replayed");
            }
            let oldSessionRevoked = false;
            try {
                const rotated = await deps.sessionService.createSession({
                    rageAuthUserId: session.rageAuthUserId,
                    hardwareId: input.hardware_id,
                    gpuHardwareId: input.gpu_hardware_id,
                    rageAuthSessionToken: rageAuthToken,
                    loaderVersion: input.loader_version,
                    ipAddress: getClientIp(req)
                });
                await deps.sessionService.revoke(match[1]);
                oldSessionRevoked = true;
                sendEncryptedSessionJson({
                    req,
                    res,
                    sessionService: deps.sessionService,
                    session,
                    rawToken: match[1],
                    body: {
                        success: true,
                        session: rotated.rawToken,
                        proof_key: rotated.proofKey,
                        expires_in: rotated.expiresIn,
                        expires_at: rotated.session.expiresAt.toISOString()
                    }
                });
            }
            catch (error) {
                if (!oldSessionRevoked) {
                    await deps.sessionService.releaseRotation(session);
                }
                throw error;
            }
        }
        catch (error) {
            next(error);
        }
    });
    router.post("/logout", async (req, res, next) => {
        const authorization = req.header("authorization") ?? "";
        const match = authorization.match(/^Bearer ([A-Za-z0-9_-]+)$/);
        try {
            if (match) {
                const tokenValidation = await deps.sessionService.validateSessionTokenDetailed(match[1]);
                if (!tokenValidation.session) {
                    throw new AppError(401, "Invalid license or session.", sessionFailureCode(tokenValidation.failure));
                }
                const proof = await verifySessionProof({
                    req,
                    sessionService: deps.sessionService,
                    session: tokenValidation.session,
                    rawToken: match[1]
                });
                if (!proof.ok) {
                    deps.securityEventService.recordFromRequest(req, {
                        type: "session_rejected",
                        code: sessionProofFailureCode(proof.failure),
                        message: "Logout proof validation failed.",
                        sessionToken: match[1]
                    });
                    throw new AppError(401, "Invalid license or session.", sessionProofFailureCode(proof.failure));
                }
                try {
                    req.body = decryptSessionRequestBody({
                        req,
                        sessionService: deps.sessionService,
                        session: tokenValidation.session,
                        rawToken: match[1]
                    });
                }
                catch (error) {
                    recordAppError(deps.securityEventService, req, error, "payload_rejected", match[1]);
                    throw error;
                }
                const input = loginSchema
                    .pick({
                    hardware_id: true,
                    gpu_hardware_id: true,
                    loader_version: true
                })
                    .parse(req.body);
                const binding = deps.sessionService.validateSessionBindingDetailed(tokenValidation.session, {
                    hardwareId: input.hardware_id,
                    gpuHardwareId: input.gpu_hardware_id,
                    loaderVersion: input.loader_version
                });
                if (!binding.session) {
                    deps.securityEventService.recordFromRequest(req, {
                        type: "session_rejected",
                        code: sessionFailureCode(binding.failure),
                        message: "Logout binding validation failed.",
                        hardwareId: input.hardware_id,
                        gpuHardwareId: input.gpu_hardware_id,
                        loaderVersion: input.loader_version,
                        sessionToken: match[1]
                    });
                    throw new AppError(401, "Invalid license or session.", sessionFailureCode(binding.failure));
                }
                const rageAuthToken = deps.sessionService.getRageAuthSessionToken(tokenValidation.session);
                try {
                    await deps.rageAuthService.markOffline(rageAuthToken);
                }
                catch (error) {
                    recordAppError(deps.securityEventService, req, error, "session_rejected", match[1]);
                }
                await deps.sessionService.revoke(match[1]);
                sendEncryptedSessionJson({
                    req,
                    res,
                    sessionService: deps.sessionService,
                    session: tokenValidation.session,
                    rawToken: match[1],
                    body: { success: true }
                });
                return;
            }
            res.json({ success: true });
        }
        catch (error) {
            next(error);
        }
    });
    return router;
}
function sessionFailureCode(failure) {
    switch (failure) {
        case "hwid_mismatch":
            return "hwid_mismatch";
        case "gpu_hwid_mismatch":
            return "gpu_hwid_mismatch";
        case "loader_version_mismatch":
            return "loader_version_mismatch";
        case "session_expired":
            return "session_expired";
        case "session_revoked":
            return "session_revoked";
        case "session_invalid":
        default:
            return "session_invalid";
    }
}
function recordAppError(securityEvents, req, error, type, sessionToken) {
    if (!(error instanceof AppError) || !error.publicCode) {
        return;
    }
    securityEvents.recordFromRequest(req, {
        type,
        code: error.publicCode,
        message: error.publicMessage,
        hardwareId: typeof req.body?.hardware_id === "string" ? req.body.hardware_id : undefined,
        gpuHardwareId: typeof req.body?.gpu_hardware_id === "string" ? req.body.gpu_hardware_id : undefined,
        loaderVersion: typeof req.body?.loader_version === "string" ? req.body.loader_version : undefined,
        sessionToken
    });
}
