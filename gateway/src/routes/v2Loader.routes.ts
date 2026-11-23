import { Router } from "express";
import { env } from "../config/env.js";
import type { LoaderStatusService } from "../services/loaderStatus.service.js";
import type { V2ProtocolService } from "../services/v2Protocol.service.js";

export function v2LoaderRoutes(deps: {
  loaderStatusService: LoaderStatusService;
  protocolService: V2ProtocolService;
}) {
  const router = Router();

  router.post("/status", async (_req, res, next) => {
    try {
      const status = await deps.loaderStatusService.getStatus();
      const issuedAt = Math.floor(Date.now() / 1000);
      const manifest = await deps.protocolService.signLoaderStatus({
        application_id: env.V2_APPLICATION_ID,
        status: status.status,
        title: status.title,
        message: status.message,
        revision: status.revision,
        updated_at: status.updatedAt.toISOString(),
        issued_at: issuedAt,
        expires_at: issuedAt + 60
      });
      res.setHeader("Cache-Control", "no-store");
      res.json({
        success: true,
        status: status.status,
        title: status.title,
        message: status.message,
        revision: status.revision,
        updated_at: status.updatedAt.toISOString(),
        manifest
      });
    } catch (error) {
      next(error);
    }
  });

  return router;
}
