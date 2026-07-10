import express from "express";
import helmet from "helmet";
import { env } from "./config/env.js";
import { adminRoutes } from "./routes/admin.routes.js";
import { authRoutes } from "./routes/auth.routes.js";
import { loaderRoutes } from "./routes/loader.routes.js";
import { presenceRoutes } from "./routes/presence.routes.js";
import { protectedRoutes } from "./routes/protected.routes.js";
import { LoaderStatusService } from "./services/loaderStatus.service.js";
import { RageAuthService } from "./services/rageauth.service.js";
import { SecurityEventService } from "./services/securityEvent.service.js";
import { SessionService } from "./services/session.service.js";
import { adminRateLimit, loaderStatusRateLimit, sessionRateLimit } from "./middleware/rateLimit.js";
import { trustedClientGuard } from "./middleware/trustedClient.js";
import { errorHandler, notFoundHandler } from "./utils/errors.js";
const app = express();
const rageAuthService = new RageAuthService();
const sessionService = new SessionService();
const loaderStatusService = new LoaderStatusService();
const securityEventService = new SecurityEventService();
app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet());
app.use(express.json({
    limit: "16kb",
    verify: (req, _res, buf) => {
        req.rawBody = Buffer.from(buf);
    }
}));
app.get("/health", (_req, res) => {
    res.json({ ok: true, session_store: sessionService.storeName });
});
const trustedClient = trustedClientGuard(securityEventService);
app.use("/loader", trustedClient, loaderStatusRateLimit(securityEventService), loaderRoutes({ loaderStatusService }));
app.use("/admin", adminRateLimit(securityEventService), adminRoutes({
    loaderStatusService,
    securityEventService,
    sessionService
}));
app.use("/auth", trustedClient, sessionRateLimit(securityEventService), authRoutes({
    rageAuthService,
    sessionService,
    loaderStatusService,
    securityEventService
}));
app.use("/protected", trustedClient, sessionRateLimit(securityEventService), protectedRoutes({
    rageAuthService,
    sessionService,
    loaderStatusService,
    securityEventService
}));
app.use("/presence", trustedClient, sessionRateLimit(securityEventService), presenceRoutes({
    rageAuthService,
    sessionService,
    loaderStatusService,
    securityEventService
}));
app.use(notFoundHandler);
app.use(errorHandler);
async function main() {
    await sessionService.connect();
    await loaderStatusService.connect();
    await securityEventService.connect();
    const server = app.listen(env.PORT, () => {
        console.log(`RageAuth secure loader gateway listening on port ${env.PORT}`);
    });
    async function shutdown(signal) {
        console.log(`Received ${signal}; shutting down secure loader gateway`);
        server.close(async () => {
            await sessionService.disconnect();
            await loaderStatusService.disconnect();
            await securityEventService.disconnect();
            process.exit(0);
        });
    }
    process.on("SIGTERM", () => void shutdown("SIGTERM"));
    process.on("SIGINT", () => void shutdown("SIGINT"));
}
main().catch((error) => {
    console.error("Failed to start secure loader gateway", error instanceof Error ? error.message : error);
    process.exit(1);
});
