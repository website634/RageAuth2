import { Router } from "express";
import { allowedLoaderVersions } from "../config/env.js";
import { loginHwidRateLimit, loginIpRateLimit } from "../middleware/rateLimit.js";
import { AppError, getClientIp } from "../utils/errors.js";
import { loginSchema } from "../validators/auth.validators.js";
export function authRoutes(deps) {
    const router = Router();
    router.post("/login", loginIpRateLimit, loginHwidRateLimit(), async (req, res, next) => {
        try {
            const input = loginSchema.parse(req.body);
            if (!allowedLoaderVersions.has(input.loader_version)) {
                throw new AppError(403, "Loader version is not allowed.");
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
                expires_in: backendSession.expiresIn
            });
        }
        catch (error) {
            next(error);
        }
    });
    router.post("/session", async (req, res, next) => {
        try {
            const authorization = req.header("authorization") ?? "";
            const match = authorization.match(/^Bearer ([A-Za-z0-9_-]+)$/);
            if (!match) {
                throw new AppError(401, "Invalid license or session.");
            }
            const input = loginSchema
                .pick({
                hardware_id: true,
                gpu_hardware_id: true,
                loader_version: true
            })
                .parse(req.body);
            const session = await deps.sessionService.validateSession({
                rawToken: match[1],
                hardwareId: input.hardware_id,
                gpuHardwareId: input.gpu_hardware_id,
                loaderVersion: input.loader_version
            });
            if (!session) {
                throw new AppError(401, "Invalid license or session.");
            }
            res.json({
                success: true,
                user_id: session.rageAuthUserId,
                expires_at: session.expiresAt.toISOString()
            });
        }
        catch (error) {
            next(error);
        }
    });
    router.post("/logout", async (req, res, next) => {
        const authorization = req.header("authorization") ?? "";
        const match = authorization.match(/^Bearer ([A-Za-z0-9_-]+)$/);
        try {
            if (match) {
                await deps.sessionService.revoke(match[1]);
            }
            res.json({ success: true });
        }
        catch (error) {
            next(error);
        }
    });
    return router;
}
