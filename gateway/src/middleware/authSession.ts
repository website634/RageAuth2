import type { NextFunction, Request, Response } from "express";
import type { ZodType, output } from "zod";
import { allowedLoaderVersions } from "../config/env.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import { isLoaderInUpdateMode, loaderUpdatePayload } from "../services/loaderStatus.service.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService, SessionValidationFailure } from "../services/session.service.js";
import { AppError } from "../utils/errors.js";
import { decryptSessionRequestBody, sendEncryptedSessionJson } from "../utils/secureEnvelope.js";
import { sessionProofFailureCode, verifySessionProof } from "./sessionProof.js";
import { protectedActionSchema } from "../validators/auth.validators.js";

export function authSession(
  sessionService: SessionService,
  loaderStatusService: LoaderStatusService,
  securityEvents: SecurityEventService,
  options: {
    protocolVersion?: number;
    applicationId?: string;
    allowDuringUpdate?: boolean;
    allowRotationRecovery?: boolean;
    bodySchema?: ZodType<output<typeof protectedActionSchema>>;
  } = {}
) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const authorization = req.header("authorization") ?? "";
    const match = authorization.match(/^Bearer ([A-Za-z0-9_-]+)$/);
    const rawToken = match?.[1];
    if (!rawToken) {
      res.status(401).json({ success: false, error: "Invalid license or session.", code: "session_missing" });
      return;
    }

    try {
      const tokenValidation =
        await sessionService.validateSessionTokenDetailed(rawToken, {
          allowRotationRecovery: options.allowRotationRecovery
        });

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
        rawToken
      });
      if (!proof.ok) {
        securityEvents.recordFromRequest(req, {
          type: "session_rejected",
          code: sessionProofFailureCode(proof.failure),
          message: "Protected action proof validation failed.",
          sessionToken: rawToken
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
          rawToken
        });
      } catch (error) {
        recordAppError(securityEvents, req, error, rawToken);
        throw error;
      }

      const parsed = (
        options.bodySchema ?? protectedActionSchema
      ).safeParse(req.body);
      if (!parsed.success) {
        securityEvents.recordFromRequest(req, {
          type: "session_rejected",
          code: "session_payload_schema_invalid",
          message: "Protected action payload schema validation failed.",
          sessionToken: rawToken
        });
        sendEncryptedSessionJson({
          req,
          res,
          sessionService,
          session: tokenValidation.session,
          rawToken,
          body: {
            success: false,
            error: "Invalid license or session.",
            code: "session_payload_schema_invalid"
          },
          statusCode: 400
        });
        return;
      }
      if (!allowedLoaderVersions.has(parsed.data.loader_version)) {
        securityEvents.recordFromRequest(req, {
          type: "session_rejected",
          code: "loader_version_not_allowed",
          message: "Protected action loader version validation failed.",
          hardwareId: typeof req.body?.hardware_id === "string" ? req.body.hardware_id : undefined,
          gpuHardwareId: typeof req.body?.gpu_hardware_id === "string" ? req.body.gpu_hardware_id : undefined,
          loaderVersion: typeof req.body?.loader_version === "string" ? req.body.loader_version : undefined,
          sessionToken: rawToken
        });
        sendEncryptedSessionJson({
          req,
          res,
          sessionService,
          session: tokenValidation.session,
          rawToken,
          body: {
            success: false,
            error: "Invalid license or session.",
            code: "loader_version_not_allowed"
          },
          statusCode: 403
        });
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
          sessionToken: rawToken
        });
        res.status(401).json({
          success: false,
          error: "Invalid license or session.",
          code: sessionFailureCode(validation.failure)
        });
        return;
      }
      if (
        (
          options.protocolVersion !== undefined &&
          validation.session.protocolVersion !== options.protocolVersion
        ) ||
        (
          options.applicationId !== undefined &&
          validation.session.applicationId !== options.applicationId
        )
      ) {
        securityEvents.recordFromRequest(req, {
          type: "session_rejected",
          code: "protocol_session_required",
          message: "The session does not belong to the required protocol.",
          sessionToken: rawToken
        });
        res.status(401).json({
          success: false,
          error: "Invalid license or session.",
          code: "protocol_session_required"
        });
        return;
      }

      const loaderStatus = await loaderStatusService.getStatus();
      if (!options.allowDuringUpdate && isLoaderInUpdateMode(loaderStatus)) {
        securityEvents.recordFromRequest(req, {
          type: "loader_update_block",
          severity: "info",
          code: "loader_update_required",
          message: "Protected action blocked by loader update mode.",
          hardwareId: parsed.data.hardware_id,
          gpuHardwareId: parsed.data.gpu_hardware_id,
          loaderVersion: parsed.data.loader_version,
          sessionToken: rawToken
        });
        sendEncryptedSessionJson({
          req,
          res,
          sessionService,
          session: tokenValidation.session,
          rawToken,
          body: loaderUpdatePayload(loaderStatus),
          statusCode: 423
        });
        return;
      }

      req.backendSession = tokenValidation.session;
      req.backendSessionToken = rawToken;
      next();
    } catch (error) {
      next(error);
    }
  };
}

function recordAppError(
  securityEvents: SecurityEventService,
  req: Request,
  error: unknown,
  sessionToken: string
): void {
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

function sessionFailureCode(failure: SessionValidationFailure): string {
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
