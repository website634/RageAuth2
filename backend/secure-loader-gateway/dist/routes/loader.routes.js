import { Router } from "express";
import { publicLoaderStatus } from "../services/loaderStatus.service.js";
export function loaderRoutes(deps) {
    const router = Router();
    router.post("/status", async (_req, res, next) => {
        try {
            const status = await deps.loaderStatusService.getStatus();
            res.json({
                success: true,
                ...publicLoaderStatus(status)
            });
        }
        catch (error) {
            next(error);
        }
    });
    return router;
}
