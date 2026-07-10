import { allowedLoaderVersions } from "../config/env.js";
import { isLoaderInUpdateMode, loaderUpdatePayload } from "../services/loaderStatus.service.js";
import { AppError } from "../utils/errors.js";
import { decryptSessionRequestBody, sendEncryptedSessionJson } from "../utils/secureEnvelope.js";
import { sessionProofFailureCode, verifySessionProof } from "./sessionProof.js";
import { protectedActionSchema } from "../validators/auth.validators.js";
export function authSession(sessionService, loaderStatusService, securityEvents) {
    return async (req, res, next) => {
        const authorization = req.header("authorization") ?? "";
        const match = authorization.match(/^Bearer ([A-Za-z0-9_-]+)$/);
        if (!match) {
            res.status(401).json({ success: false, error: "Invalid license or session.", code: "session_missing" });
            return;
        }
        try {
            const tokenValidation = await sessionService.validateSessionTokenDetailed(match[1]);
            if (!tokenValidation.session) {
                res.status(401).json({
                    success: false,
                    error: "Invalid license or session.",
                    code: sessionFailureCode(tokenValidation.failure)
                });
                return;
            }
            const proof = await verifySessionProof({
                req,
                sessionService,
                session: tokenValidation.session,
                rawToken: match[1]
            });
            if (!proof.ok) {
                securityEvents.recordFromRequest(req, {
                    type: "session_rejected",
                    code: sessionProofFailureCode(proof.failure),
                    message: "Protected action proof validation failed.",
                    sessionToken: match[1]
                });
                res.status(401).json({
                    success: false,
                    error: "Invalid license or session.",
                    code: sessionProofFailureCode(proof.failure)
                });
                return;
            }
            try {
                req.body = decryptSessionRequestBody({
                    req,
                    sessionService,
                    session: tokenValidation.session,
                    rawToken: match[1]
                });
            }
            catch (error) {
                recordAppError(securityEvents, req, error, match[1]);
                throw error;
            }
            const parsed = protectedActionSchema.safeParse(req.body);
            if (!parsed.success || !allowedLoaderVersions.has(parsed.data.loader_version)) {
                securityEvents.recordFromRequest(req, {
                    type: "session_rejected",
                    code: "loader_version_not_allowed",
                    message: "Protected action loader version validation failed.",
                    hardwareId: typeof req.body?.hardware_id === "string" ? req.body.hardware_id : undefined,
                    gpuHardwareId: typeof req.body?.gpu_hardware_id === "string" ? req.body.gpu_hardware_id : undefined,
                    loaderVersion: typeof req.body?.loader_version === "string" ? req.body.loader_version : undefined,
                    sessionToken: match[1]
                });
                res.status(403).json({ success: false, error: "Invalid license or session.", code: "loader_version_not_allowed" });
                return;
            }
            const validation = sessionService.validateSessionBindingDetailed(tokenValidation.session, {
                hardwareId: parsed.data.hardware_id,
                gpuHardwareId: parsed.data.gpu_hardware_id,
                loaderVersion: parsed.data.loader_version
            });
            if (!validation.session) {
                securityEvents.recordFromRequest(req, {
                    type: "session_rejected",
                    code: sessionFailureCode(validation.failure),
                    message: "Protected action session binding validation failed.",
                    hardwareId: parsed.data.hardware_id,
                    gpuHardwareId: parsed.data.gpu_hardware_id,
                    loaderVersion: parsed.data.loader_version,
                    sessionToken: match[1]
                });
                res.status(401).json({
                    success: false,
                    error: "Invalid license or session.",
                    code: sessionFailureCode(validation.failure)
                });
                return;
            }
            const loaderStatus = await loaderStatusService.getStatus();
            if (isLoaderInUpdateMode(loaderStatus)) {
                securityEvents.recordFromRequest(req, {
                    type: "loader_update_block",
                    severity: "info",
                    code: "loader_update_required",
                    message: "Protected action blocked by loader update mode.",
                    hardwareId: parsed.data.hardware_id,
                    gpuHardwareId: parsed.data.gpu_hardware_id,
                    loaderVersion: parsed.data.loader_version,
                    sessionToken: match[1]
                });
                sendEncryptedSessionJson({
                    req,
                    res,
                    sessionService,
                    session: tokenValidation.session,
                    rawToken: match[1],
                    body: loaderUpdatePayload(loaderStatus),
                    statusCode: 423
                });
                return;
            }
            req.backendSession = tokenValidation.session;
            req.backendSessionToken = match[1];
            next();
        }
        catch (error) {
            next(error);
        }
    };
}
function recordAppError(securityEvents, req, error, sessionToken) {
    if (!(error instanceof AppError) || !error.publicCode) {
        return;
    }
    securityEvents.recordFromRequest(req, {
        type: "payload_rejected",
        code: error.publicCode,
        message: error.publicMessage,
        sessionToken
    });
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
