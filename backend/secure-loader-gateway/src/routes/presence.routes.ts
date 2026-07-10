import { Router } from "express";
import { env } from "../config/env.js";
import { authSession } from "../middleware/authSession.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import type { RageAuthService } from "../services/rageauth.service.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService } from "../services/session.service.js";
import { sendEncryptedSessionJson } from "../utils/secureEnvelope.js";

export function presenceRoutes(deps: {
  rageAuthService: RageAuthService;
  sessionService: SessionService;
  loaderStatusService: LoaderStatusService;
  securityEventService: SecurityEventService;
}) {
  const router = Router();

  router.post(
    "/heartbeat",
    authSession(
      deps.sessionService,
      deps.loaderStatusService,
      deps.securityEventService
    ),
    async (req, res, next) => {
      try {
        if (!req.backendSession || !req.backendSessionToken) {
          res.status(401).json({
            success: false,
            error: "Invalid license or session.",
            code: "session_missing"
          });
          return;
        }

        const rageAuthToken = deps.sessionService.getRageAuthSessionToken(
          req.backendSession
        );
        const presence = await deps.rageAuthService.heartbeat(rageAuthToken);
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session: req.backendSession,
          rawToken: req.backendSessionToken,
          body: {
            success: true,
            presence_status: "online",
            server_time: presence.serverTime ?? new Date().toISOString(),
            next_heartbeat_seconds: env.PRESENCE_HEARTBEAT_SECONDS
          }
        });
      } catch (error) {
        next(error);
      }
    }
  );

  return router;
}
