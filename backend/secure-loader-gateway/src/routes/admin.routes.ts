import { Router } from "express";
import { adminAuthentication } from "../middleware/adminAuth.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import { publicLoaderStatus } from "../services/loaderStatus.service.js";
import type { SecurityEventService } from "../services/securityEvent.service.js";
import type { SessionService } from "../services/session.service.js";
import { loaderStatusUpdateSchema } from "../validators/auth.validators.js";

export function adminRoutes(deps: {
  loaderStatusService: LoaderStatusService;
  securityEventService: SecurityEventService;
  sessionService: SessionService;
}) {
  const router = Router();

  router.use(adminAuthentication(deps.sessionService, deps.securityEventService));

  router.get("/loader-status", async (_req, res, next) => {
    try {
      const status = await deps.loaderStatusService.getStatus();
      res.json({
        success: true,
        ...publicLoaderStatus(status)
      });
    } catch (error) {
      next(error);
    }
  });

  router.put("/loader-status", async (req, res, next) => {
    try {
      const input = loaderStatusUpdateSchema.parse(req.body);
      const status = await deps.loaderStatusService.setStatus(input);
      res.json({
        success: true,
        ...publicLoaderStatus(status)
      });
    } catch (error) {
      next(error);
    }
  });

  router.get("/security-events", async (req, res, next) => {
    try {
      const limit = Number(req.query.limit ?? 50);
      const minutes = Number(req.query.minutes ?? 60);
      const [events, summary] = await Promise.all([
        deps.securityEventService.list(Number.isFinite(limit) ? limit : 50),
        deps.securityEventService.summary(Number.isFinite(minutes) ? minutes : 60)
      ]);
      res.json({
        success: true,
        summary,
        events
      });
    } catch (error) {
      next(error);
    }
  });

  return router;
}
