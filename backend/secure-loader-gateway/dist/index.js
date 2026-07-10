import express from "express";
import helmet from "helmet";
import { env } from "./config/env.js";
import { authRoutes } from "./routes/auth.routes.js";
import { protectedRoutes } from "./routes/protected.routes.js";
import { RageAuthService } from "./services/rageauth.service.js";
import { SessionService } from "./services/session.service.js";
import { errorHandler, notFoundHandler } from "./utils/errors.js";
const app = express();
const rageAuthService = new RageAuthService();
const sessionService = new SessionService();
app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet());
app.use(express.json({ limit: "16kb" }));
app.get("/health", (_req, res) => {
    res.json({ ok: true, session_store: sessionService.storeName });
});
app.use("/auth", authRoutes({ rageAuthService, sessionService }));
app.use("/protected", protectedRoutes({ rageAuthService, sessionService }));
app.use(notFoundHandler);
app.use(errorHandler);
async function main() {
    await sessionService.connect();
    const server = app.listen(env.PORT, () => {
        console.log(`RageAuth secure loader gateway listening on port ${env.PORT}`);
    });
    async function shutdown(signal) {
        console.log(`Received ${signal}; shutting down secure loader gateway`);
        server.close(async () => {
            await sessionService.disconnect();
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
