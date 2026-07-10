import { Router } from "express";
import { env } from "../config/env.js";
import { authSession } from "../middleware/authSession.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import type { RageAuthService } from "../services/rageauth.service.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService } from "../services/session.service.js";
import { sendEncryptedSessionJson } from "../utils/secureEnvelope.js";

export function protectedRoutes(deps: {
  rageAuthService: RageAuthService;
  sessionService: SessionService;
  loaderStatusService: LoaderStatusService;
  securityEventService: SecurityEventService;
}) {
  const router = Router();

  router.post("/action", authSession(deps.sessionService, deps.loaderStatusService, deps.securityEventService), async (req, res, next) => {
    try {
      if (env.RECHECK_RAGEAUTH_ON_PROTECTED_ACTION && req.backendSession) {
        const rageAuthToken = deps.sessionService.getRageAuthSessionToken(req.backendSession);
        await deps.rageAuthService.assertSessionAllowed(rageAuthToken);
      }

      if (req.backendSession && req.backendSessionToken) {
        sendEncryptedSessionJson({
          req,
          res,
          sessionService: deps.sessionService,
          session: req.backendSession,
          rawToken: req.backendSessionToken,
          body: {
            success: true,
            message: "Protected server-side action completed."
          }
        });
        return;
      }

      res.status(401).json({ success: false, error: "Invalid license or session.", code: "session_missing" });
    } catch (error) {
      next(error);
    }
  });

  return router;
}
