import type { NextFunction, Request, Response } from "express";
import { allowedLoaderVersions } from "../config/env.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import { isLoaderInUpdateMode, loaderUpdatePayload } from "../services/loaderStatus.service.js";
import type { SessionService, SessionValidationFailure } from "../services/session.service.js";
import { decryptSessionRequestBody, sendEncryptedSessionJson } from "../utils/secureEnvelope.js";
import { sessionProofFailureCode, verifySessionProof } from "./sessionProof.js";
import { protectedActionSchema } from "../validators/auth.validators.js";

export function authSession(sessionService: SessionService, loaderStatusService: LoaderStatusService) {
  return async (req: Request, res: Response, next: NextFunction) => {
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
        res.status(401).json({
          success: false,
          error: "Invalid license or session.",
          code: sessionProofFailureCode(proof.failure)
        });
        return;
      }

      req.body = decryptSessionRequestBody({
        req,
        sessionService,
        session: tokenValidation.session,
        rawToken: match[1]
      });

      const parsed = protectedActionSchema.safeParse(req.body);
      if (!parsed.success || !allowedLoaderVersions.has(parsed.data.loader_version)) {
        res.status(403).json({ success: false, error: "Invalid license or session.", code: "loader_version_not_allowed" });
        return;
      }

      const validation = sessionService.validateSessionBindingDetailed(tokenValidation.session, {
        hardwareId: parsed.data.hardware_id,
        gpuHardwareId: parsed.data.gpu_hardware_id,
        loaderVersion: parsed.data.loader_version
      });
      if (!validation.session) {
        res.status(401).json({
          success: false,
          error: "Invalid license or session.",
          code: sessionFailureCode(validation.failure)
        });
        return;
      }

      const loaderStatus = await loaderStatusService.getStatus();
      if (isLoaderInUpdateMode(loaderStatus)) {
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
    } catch (error) {
      next(error);
    }
  };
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
