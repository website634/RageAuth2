import { Router, type Request } from "express";
import { allowedLoaderVersions } from "../config/env.js";
import { loginHwidRateLimit, loginIpRateLimit } from "../middleware/rateLimit.js";
import { sessionProofFailureCode, verifySessionProof } from "../middleware/sessionProof.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import { isLoaderInUpdateMode, loaderUpdatePayload } from "../services/loaderStatus.service.js";
import type { RageAuthService } from "../services/rageauth.service.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService, SessionValidationFailure } from "../services/session.service.js";
import type { StoredSession } from "../types/session.js";
import { AppError, getClientIp } from "../utils/errors.js";
import { decryptSessionRequestBody, sendEncryptedSessionJson } from "../utils/secureEnvelope.js";
import { loginSchema } from "../validators/auth.validators.js";

type AuthRouteDependencies = {
  rageAuthService: RageAuthService;
  sessionService: SessionService;
  loaderStatusService: LoaderStatusService;
  securityEventService: SecurityEventService;
};

export function authRoutes(deps: AuthRouteDependencies) {
  const router = Router();

  router.post("/login", loginIpRateLimit(deps.sessionService, deps.securityEventService), loginHwidRateLimit(deps.sessionService, deps.securityEventService), async (req, res, next) => {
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
          message: "Login blocked by loader update mode.",
          licenseCode: input.license,
          hardwareId: input.hardware_id,
          gpuHardwareId: input.gpu_hardware_id,
          loaderVersion: input.loader_version,
          statusCode: 423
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
      await markEvictedSessionsOffline(
        deps,
        backendSession.evictedSessions
      );

      deps.securityEventService.recordFromRequest(req, {
        type: "login_succeeded",
        severity: "info",
        code: "license_login_succeeded",
        message: "License login succeeded and a gateway session was issued.",
        licenseCode: input.license,
        hardwareId: input.hardware_id,
        gpuHardwareId: input.gpu_hardware_id,
        loaderVersion: input.loader_version,
        sessionToken: backendSession.rawToken,
        userId: rageAuthSession.userId,
        statusCode: 200
      });

      res.json({
        success: true,
        session: backendSession.rawToken,
        proof_key: backendSession.proofKey,
        expires_in: backendSession.expiresIn,
        expires_at: backendSession.session.expiresAt.toISOString()
      });
    } catch (error) {
      recordAppError(deps.securityEventService, req, error, "login_rejected");
      next(error);
    }
  });

  router.post("/session", async (req, res, next) => {
    try {
      const authorization = req.header("authorization") ?? "";
      const match = authorization.match(/^Bearer ([A-Za-z0-9_-]+)$/);
      const rawToken = match?.[1];
      if (!rawToken) {
        throw new AppError(401, "Invalid license or session.", "session_missing");
      }

      const tokenValidation =
        await deps.sessionService.validateSessionTokenDetailed(rawToken);
      if (!tokenValidation.session) {
        throw new AppError(401, "Invalid license or session.", sessionFailureCode(tokenValidation.failure));
      }

      const session = tokenValidation.session;
      const proof = await verifySessionProof({
        req,
        sessionService: deps.sessionService,
        session,
        rawToken
      });
      if (!proof.ok) {
        deps.securityEventService.recordFromRequest(req, {
          type: "session_rejected",
          code: sessionProofFailureCode(proof.failure),
          message: "Session proof validation failed.",
          sessionToken: rawToken
        });
        throw new AppError(401, "Invalid license or session.", sessionProofFailureCode(proof.failure));
      }

      try {
        req.body = decryptSessionRequestBody({
          req,
          sessionService: deps.sessionService,
          session,
          rawToken
        });
      } catch (error) {
        recordAppError(deps.securityEventService, req, error, "payload_rejected", rawToken);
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
          sessionToken: rawToken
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
          sessionToken: rawToken
        });
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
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
        rawToken,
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

  router.post("/rotate", async (req, res, next) => {
    try {
      const authorization = req.header("authorization") ?? "";
      const match = authorization.match(/^Bearer ([A-Za-z0-9_-]+)$/);
      const rawToken = match?.[1];
      if (!rawToken) {
        throw new AppError(401, "Invalid license or session.", "session_missing");
      }

      const tokenValidation =
        await deps.sessionService.validateSessionTokenDetailed(rawToken);
      if (!tokenValidation.session) {
        throw new AppError(401, "Invalid license or session.", sessionFailureCode(tokenValidation.failure));
      }

      const session = tokenValidation.session;
      const proof = await verifySessionProof({
        req,
        sessionService: deps.sessionService,
        session,
        rawToken
      });
      if (!proof.ok) {
        deps.securityEventService.recordFromRequest(req, {
          type: "session_rejected",
          code: sessionProofFailureCode(proof.failure),
          message: "Session rotation proof validation failed.",
          sessionToken: rawToken
        });
        throw new AppError(401, "Invalid license or session.", sessionProofFailureCode(proof.failure));
      }

      try {
        req.body = decryptSessionRequestBody({
          req,
          sessionService: deps.sessionService,
          session,
          rawToken
        });
      } catch (error) {
        recordAppError(deps.securityEventService, req, error, "payload_rejected", rawToken);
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
          sessionToken: rawToken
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
          sessionToken: rawToken
        });
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: loaderUpdatePayload(loaderStatus),
          statusCode: 423
        });
        return;
      }

      const rageAuthToken = deps.sessionService.getRageAuthSessionToken(session);
      await deps.rageAuthService.assertSessionAllowed(rageAuthToken);
      const rotationTtlSeconds = Math.max(
        30,
        Math.ceil((session.expiresAt.getTime() - Date.now()) / 1000)
      );
      const rotationLease = await deps.sessionService.beginRotation(
        session,
        rotationTtlSeconds
      );
      if (!rotationLease) {
        throw new AppError(409, "Session rotation is already in progress.", "session_rotation_replayed");
      }

      let oldSessionRevoked = false;
      let rotatedCoreToken: string | null = null;
      let rotatedGatewayToken: string | null = null;
      try {
        const absoluteExpiresAt = deps.sessionService.rotationDeadline(session);
        if (absoluteExpiresAt.getTime() < Date.now() + 2000) {
          throw new AppError(401, "Invalid license or session.", "session_expired");
        }
        rotatedCoreToken = await deps.rageAuthService.rotateSession(rageAuthToken);
        const rotated = await deps.sessionService.createSession({
          rageAuthUserId: session.rageAuthUserId,
          absoluteExpiresAt,
          hardwareId: input.hardware_id,
          gpuHardwareId: input.gpu_hardware_id,
          rageAuthSessionToken: rotatedCoreToken,
          loaderVersion: input.loader_version,
          ipAddress: getClientIp(req)
        });
        rotatedGatewayToken = rotated.rawToken;
        await markEvictedSessionsOffline(deps, rotated.evictedSessions);

        await deps.sessionService.revoke(rawToken);
        oldSessionRevoked = true;
        try {
          await deps.rageAuthService.markOffline(rageAuthToken);
        } catch {
          // The old core token can expire during handoff; the replacement is authoritative.
        }
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session,
          rawToken,
          body: {
            success: true,
            session: rotated.rawToken,
            proof_key: rotated.proofKey,
            expires_in: rotated.expiresIn,
            expires_at: rotated.session.expiresAt.toISOString()
          }
        });
      } catch (error) {
        if (!oldSessionRevoked) {
          if (rotatedGatewayToken) {
            await deps.sessionService.revoke(rotatedGatewayToken).catch(() => undefined);
          }
          if (rotatedCoreToken) {
            await deps.rageAuthService.markOffline(rotatedCoreToken).catch(() => undefined);
          }
          await deps.sessionService.releaseRotation(session, rotationLease);
        }
        throw error;
      }
    } catch (error) {
      next(error);
    }
  });

  router.post("/logout", async (req, res, next) => {
    const authorization = req.header("authorization") ?? "";
    const match = authorization.match(/^Bearer ([A-Za-z0-9_-]+)$/);
    const rawToken = match?.[1];
    try {
      if (rawToken) {
        const tokenValidation =
          await deps.sessionService.validateSessionTokenDetailed(rawToken);
        if (!tokenValidation.session) {
          throw new AppError(401, "Invalid license or session.", sessionFailureCode(tokenValidation.failure));
        }

        const proof = await verifySessionProof({
          req,
          sessionService: deps.sessionService,
          session: tokenValidation.session,
          rawToken
        });
        if (!proof.ok) {
          deps.securityEventService.recordFromRequest(req, {
            type: "session_rejected",
            code: sessionProofFailureCode(proof.failure),
            message: "Logout proof validation failed.",
            sessionToken: rawToken
          });
          throw new AppError(401, "Invalid license or session.", sessionProofFailureCode(proof.failure));
        }

        try {
          req.body = decryptSessionRequestBody({
            req,
            sessionService: deps.sessionService,
            session: tokenValidation.session,
            rawToken
          });
        } catch (error) {
          recordAppError(deps.securityEventService, req, error, "payload_rejected", rawToken);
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
            sessionToken: rawToken
          });
          throw new AppError(401, "Invalid license or session.", sessionFailureCode(binding.failure));
        }

        const rageAuthToken = deps.sessionService.getRageAuthSessionToken(
          tokenValidation.session
        );
        try {
          await deps.rageAuthService.markOffline(rageAuthToken);
        } catch (error) {
          recordAppError(
            deps.securityEventService,
            req,
            error,
            "session_rejected",
            rawToken
          );
        }
        await deps.sessionService.revoke(rawToken);
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session: tokenValidation.session,
          rawToken,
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

async function markEvictedSessionsOffline(
  deps: AuthRouteDependencies,
  sessions: StoredSession[]
): Promise<void> {
  await Promise.all(
    sessions.map(async (session) => {
      try {
        const coreToken = deps.sessionService.getRageAuthSessionToken(session);
        await deps.rageAuthService.markOffline(coreToken);
      } catch {
        deps.securityEventService.recordOperational({
          type: "application_error",
          severity: "warning",
          code: "evicted_core_session_cleanup_failed",
          message:
            "An evicted core session could not be marked offline after a committed gateway session.",
          path: "legacy-session-eviction",
          metadata: {
            protocol_version: 1,
            session_hash: session.tokenHash.slice(0, 16)
          }
        });
      }
    })
  );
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

function recordAppError(
  securityEvents: SecurityEventService,
  req: Request,
  error: unknown,
  type: "login_rejected" | "payload_rejected" | "session_rejected",
  sessionToken?: string
): void {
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
    licenseCode: typeof req.body?.license === "string" ? req.body.license : undefined,
    sessionToken,
    statusCode: error.statusCode,
    metadata: error.auditMetadata
  });
}
