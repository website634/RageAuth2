import { allowedLoaderVersions } from "../config/env.js";
import { protectedActionSchema } from "../validators/auth.validators.js";
export function authSession(sessionService) {
    return async (req, res, next) => {
        const authorization = req.header("authorization") ?? "";
        const match = authorization.match(/^Bearer ([A-Za-z0-9_-]+)$/);
        if (!match) {
            res.status(401).json({ success: false, error: "Invalid license or session." });
            return;
        }
        const parsed = protectedActionSchema.safeParse(req.body);
        if (!parsed.success || !allowedLoaderVersions.has(parsed.data.loader_version)) {
            res.status(403).json({ success: false, error: "Invalid license or session." });
            return;
        }
        try {
            const session = await sessionService.validateSession({
                rawToken: match[1],
                hardwareId: parsed.data.hardware_id,
                gpuHardwareId: parsed.data.gpu_hardware_id,
                loaderVersion: parsed.data.loader_version
            });
            if (!session) {
                res.status(401).json({ success: false, error: "Invalid license or session." });
                return;
            }
            req.backendSession = session;
            req.backendSessionToken = match[1];
            next();
        }
        catch (error) {
            next(error);
        }
    };
}
