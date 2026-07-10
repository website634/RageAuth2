import { Router } from "express";
import { env } from "../config/env.js";
import { authSession } from "../middleware/authSession.js";
export function protectedRoutes(deps) {
    const router = Router();
    router.post("/action", authSession(deps.sessionService), async (req, res, next) => {
        try {
            if (env.RECHECK_RAGEAUTH_ON_PROTECTED_ACTION && req.backendSession) {
                const rageAuthToken = deps.sessionService.getRageAuthSessionToken(req.backendSession);
                await deps.rageAuthService.assertSessionAllowed(rageAuthToken);
            }
            res.json({
                success: true,
                message: "Protected server-side action completed."
            });
        }
        catch (error) {
            next(error);
        }
    });
    return router;
}
