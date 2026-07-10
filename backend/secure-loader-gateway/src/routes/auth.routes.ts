import { Router } from "express";
import { allowedLoaderVersions } from "../config/env.js";
import { loginHwidRateLimit, loginIpRateLimit } from "../middleware/rateLimit.js";
import { sessionProofFailureCode, verifySessionProof } from "../middleware/sessionProof.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import { isLoaderInUpdateMode, loaderUpdatePayload } from "../services/loaderStatus.service.js";
import type { RageAuthService } from "../services/rageauth.service.js";
import type { SessionService, SessionValidationFailure } from "../services/session.service.js";
import { AppError, getClientIp } from "../utils/errors.js";
import { decryptSessionRequestBody, sendEncryptedSessionJson } from "../utils/secureEnvelope.js";
import { loginSchema } from "../validators/auth.validators.js";

export function authRoutes(deps: {
  rageAuthService: RageAuthService;
  sessionService: SessionService;
  loaderStatusService: LoaderStatusService;
}) {
  const router = Router();

  router.post("/login", loginIpRateLimit, loginHwidRateLimit(), async (req, res, next) => {
    try {
      const input = loginSchema.parse(req.body);
      if (!allowedLoaderVersions.has(input.loader_version)) {
        throw new AppError(403, "Loader version is not allowed.", "loader_version_not_allowed");
      }

      const loaderStatus = await deps.loaderStatusService.getStatus();
      if (isLoaderInUpdateMode(loaderStatus)) {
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
        expires_in: backendSession.expiresIn
      });
    } catch (error) {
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
        throw new AppError(401, "Invalid license or session.", sessionProofFailureCode(proof.failure));
      }

      req.body = decryptSessionRequestBody({
        req,
        sessionService: deps.sessionService,
        session,
        rawToken: match[1]
      });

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
        throw new AppError(401, "Invalid license or session.", sessionFailureCode(binding.failure));
      }

      const loaderStatus = await deps.loaderStatusService.getStatus();
      if (isLoaderInUpdateMode(loaderStatus)) {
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
    } catch (error) {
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
          throw new AppError(401, "Invalid license or session.", sessionProofFailureCode(proof.failure));
        }

        req.body = decryptSessionRequestBody({
          req,
          sessionService: deps.sessionService,
          session: tokenValidation.session,
          rawToken: match[1]
        });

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
          throw new AppError(401, "Invalid license or session.", sessionFailureCode(binding.failure));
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
    } catch (error) {
      next(error);
    }
  });

  return router;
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
