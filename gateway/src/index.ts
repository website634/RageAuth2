import express from "express";
import helmet from "helmet";
import { env } from "./config/env.js";
import { adminRoutes } from "./routes/admin.routes.js";
import { authRoutes } from "./routes/auth.routes.js";
import { loaderRoutes } from "./routes/loader.routes.js";
import { presenceRoutes } from "./routes/presence.routes.js";
import { protectedRoutes } from "./routes/protected.routes.js";
import { v2ArtifactRoutes } from "./routes/v2Artifact.routes.js";
import { v2AuthRoutes } from "./routes/v2Auth.routes.js";
import { v2LoaderRoutes } from "./routes/v2Loader.routes.js";
import { v2MaintenanceRoutes } from "./routes/v2Maintenance.routes.js";
import { v2PresenceRoutes } from "./routes/v2Presence.routes.js";
import { v2ProtectedRoutes } from "./routes/v2Protected.routes.js";
import { ArtifactTicketService } from "./services/artifactTicket.service.js";
import { ArtifactFileService } from "./services/artifactFile.service.js";
import { DeviceBindingService } from "./services/deviceBinding.service.js";
import { DeviceAttestationService } from "./services/deviceAttestation.service.js";
import { HardwareInventoryService } from "./services/hardwareInventory.service.js";
import { LoaderStatusService } from "./services/loaderStatus.service.js";
import { MaintenanceRestartService } from "./services/maintenanceRestart.service.js";
import { RageAuthService } from "./services/rageauth.service.js";
import { SecurityEventService } from "./services/securityEvent.service.js";
import { SessionService } from "./services/session.service.js";
import { V2ProtocolService } from "./services/v2Protocol.service.js";
import {
  adminRateLimit,
  artifactRateLimit,
  globalIpRateLimit,
  loaderStatusRateLimit,
  sessionRateLimit
} from "./middleware/rateLimit.js";
import { trustedClientGuard } from "./middleware/trustedClient.js";
import { requestContext } from "./middleware/requestContext.js";
import { operationalRequestAudit } from "./middleware/operationalAudit.js";
import { v2SignedErrorResponses } from "./middleware/v2ErrorProof.js";
import { createErrorHandler, notFoundHandler } from "./utils/errors.js";
import { sha256Hex } from "./utils/crypto.js";

const app = express();
const rageAuthService = new RageAuthService();
const sessionService = new SessionService();
const loaderStatusService = new LoaderStatusService();
const securityEventService = new SecurityEventService();
const v2ProtocolService = env.V2_ENABLED ? new V2ProtocolService() : null;
const artifactTicketService = env.V2_ENABLED ? new ArtifactTicketService() : null;
const artifactFileService = env.V2_ENABLED ? new ArtifactFileService() : null;
const deviceBindingService = env.V2_ENABLED ? new DeviceBindingService() : null;
const deviceAttestationService = env.V2_ENABLED
  ? new DeviceAttestationService()
  : null;
const hardwareInventoryService = env.V2_ENABLED
  ? new HardwareInventoryService()
  : null;
const maintenanceRestartService = env.V2_ENABLED
  ? new MaintenanceRestartService()
  : null;
const READINESS_CACHE_MS = 5_000;
const READINESS_PROBE_TIMEOUT_MS = 3_500;
const STANDARD_JSON_BODY_LIMIT_BYTES = 16 * 1024;
const V2_PREAUTH_JSON_BODY_LIMIT_BYTES = 1_200 * 1024;
let readinessCache: { checkedAt: number; ready: boolean } | null = null;
let readinessInFlight: Promise<boolean> | null = null;
let lastReportedReadiness: boolean | null = null;

app.disable("x-powered-by");
app.disable("etag");
app.set("trust proxy", env.TRUSTED_PROXY_CIDRS);
app.use(requestContext);
app.use(operationalRequestAudit(securityEventService));
app.use(helmet());
app.use((_req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Pragma", "no-cache");
  next();
});
if (v2ProtocolService) {
  app.use(v2SignedErrorResponses(v2ProtocolService));
  app.use(
    "/v2/auth/login",
    express.json({
      inflate: false,
      limit: V2_PREAUTH_JSON_BODY_LIMIT_BYTES,
      strict: true,
      verify: (req, _res, buf) => {
        (req as express.Request).bodySha256 = sha256Hex(buf);
      }
    })
  );
}
app.use(
  express.json({
    inflate: false,
    limit: STANDARD_JSON_BODY_LIMIT_BYTES,
    strict: true,
    verify: (req, _res, buf) => {
      (req as express.Request).bodySha256 = sha256Hex(buf);
      const authorization = req.headers.authorization;
      if (
        req.url?.startsWith("/admin/") ||
        (
          typeof authorization === "string" &&
          authorization.startsWith("Bearer ")
        )
      ) {
        (req as express.Request).rawBody = Buffer.from(buf);
      }
    }
  })
);
app.use(globalIpRateLimit(sessionService, securityEventService));

app.get("/health/live", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json({ ok: true, status: "alive" });
});

const readinessHandler: express.RequestHandler = async (_req, res) => {
  const ready = await checkReadiness();
  res.setHeader("Cache-Control", "no-store");
  res.status(ready ? 200 : 503).json({
    ok: ready,
    status: ready ? "ready" : "not_ready"
  });
};
app.get("/health", readinessHandler);
app.get("/health/ready", readinessHandler);

const trustedClient = trustedClientGuard(securityEventService);
app.use("/admin", adminRateLimit(sessionService, securityEventService), adminRoutes({
  loaderStatusService,
  securityEventService,
  sessionService,
  deviceBindingService,
  hardwareInventoryService,
  maintenanceRestartService,
  rageAuthService
}));
if (env.LEGACY_PROTOCOL_ENABLED) {
  app.use("/loader", trustedClient, loaderStatusRateLimit(sessionService, securityEventService), loaderRoutes({ loaderStatusService }));
  app.use("/auth", trustedClient, sessionRateLimit(sessionService, securityEventService), authRoutes({
    rageAuthService,
    sessionService,
    loaderStatusService,
    securityEventService
  }));
  app.use("/protected", trustedClient, sessionRateLimit(sessionService, securityEventService), protectedRoutes({
    rageAuthService,
    sessionService,
    loaderStatusService,
    securityEventService
  }));
  app.use("/presence", trustedClient, sessionRateLimit(sessionService, securityEventService), presenceRoutes({
    rageAuthService,
    sessionService,
    loaderStatusService,
    securityEventService
  }));
}
if (
  v2ProtocolService &&
  artifactTicketService &&
  artifactFileService &&
  deviceBindingService &&
  deviceAttestationService &&
  hardwareInventoryService &&
  maintenanceRestartService
) {
  app.use(
    "/v2/loader",
    trustedClient,
    loaderStatusRateLimit(sessionService, securityEventService),
    v2LoaderRoutes({
      loaderStatusService,
      protocolService: v2ProtocolService
    })
  );
  app.use(
    "/v2/auth",
    trustedClient,
    sessionRateLimit(sessionService, securityEventService),
    v2AuthRoutes({
      rageAuthService,
      sessionService,
      loaderStatusService,
      securityEventService,
      protocolService: v2ProtocolService,
      deviceBindingService,
      deviceAttestationService,
      hardwareInventoryService
    })
  );
  app.use(
    "/v2/protected",
    trustedClient,
    sessionRateLimit(sessionService, securityEventService),
    v2ProtectedRoutes({
      rageAuthService,
      sessionService,
      loaderStatusService,
      securityEventService,
      ticketService: artifactTicketService,
      protocolService: v2ProtocolService
    })
  );
  app.use(
    "/v2/presence",
    trustedClient,
    sessionRateLimit(sessionService, securityEventService),
    v2PresenceRoutes({
      rageAuthService,
      sessionService,
      loaderStatusService,
      maintenanceRestartService,
      securityEventService,
      protocolService: v2ProtocolService
    })
  );
  app.use(
    "/v2/maintenance",
    trustedClient,
    sessionRateLimit(sessionService, securityEventService),
    v2MaintenanceRoutes({
      sessionService,
      loaderStatusService,
      maintenanceRestartService,
      securityEventService
    })
  );
  app.use(
    "/v2/artifact",
    trustedClient,
    artifactRateLimit(sessionService, securityEventService),
    v2ArtifactRoutes({
      ticketService: artifactTicketService,
      sessionService,
      rageAuthService,
      protocolService: v2ProtocolService,
      artifactFileService,
      loaderStatusService,
      securityEventService
    })
  );
}

app.use(notFoundHandler);
app.use(createErrorHandler(securityEventService));

async function checkReadiness(): Promise<boolean> {
  const now = Date.now();
  if (
    readinessCache &&
    now - readinessCache.checkedAt < READINESS_CACHE_MS
  ) {
    return readinessCache.ready;
  }
  if (readinessInFlight) {
    return readinessInFlight;
  }

  readinessInFlight = runReadinessChecks()
    .then(({ ready, failedChecks }) => {
      readinessCache = { checkedAt: Date.now(), ready };
      if (
        lastReportedReadiness !== null &&
        lastReportedReadiness !== ready
      ) {
        securityEventService.recordOperational({
          type: ready ? "service_lifecycle" : "application_error",
          severity: ready ? "info" : "critical",
          code: ready ? "gateway_readiness_restored" : "gateway_not_ready",
          message: ready
            ? "The secure loader gateway readiness checks recovered."
            : "One or more secure loader gateway readiness checks failed.",
          metadata: {
            failed_checks: failedChecks.join(",") || "none"
          }
        });
      }
      lastReportedReadiness = ready;
      return ready;
    })
    .finally(() => {
      readinessInFlight = null;
    });
  return readinessInFlight;
}

async function runReadinessChecks(): Promise<{
  ready: boolean;
  failedChecks: string[];
}> {
  const checks: Array<{ name: string; run: () => boolean | Promise<boolean> }> = [
    { name: "core", run: () => rageAuthService.healthCheck() },
    { name: "sessions", run: () => sessionService.healthCheck() },
    { name: "loader_status", run: () => loaderStatusService.healthCheck() },
    { name: "audit", run: () => securityEventService.healthCheck() }
  ];
  if (
    v2ProtocolService &&
    artifactTicketService &&
    artifactFileService &&
    deviceBindingService &&
    deviceAttestationService &&
    hardwareInventoryService &&
    maintenanceRestartService
  ) {
    checks.push(
      { name: "v2_signing", run: () => v2ProtocolService.healthCheck() },
      { name: "artifact_tickets", run: () => artifactTicketService.healthCheck() },
      { name: "artifact_file", run: () => artifactFileService.healthCheck() },
      { name: "device_bindings", run: () => deviceBindingService.healthCheck() },
      {
        name: "device_attestation",
        run: () => deviceAttestationService.healthCheck()
      },
      {
        name: "hardware_inventory",
        run: () => hardwareInventoryService.healthCheck()
      },
      {
        name: "maintenance_restart",
        run: () => maintenanceRestartService.healthCheck()
      }
    );
  }

  const results = await Promise.all(
    checks.map(async (check) => ({
      name: check.name,
      healthy: await withProbeTimeout(check.run)
    }))
  );
  const failedChecks = results
    .filter((result) => !result.healthy)
    .map((result) => result.name);
  return {
    ready: failedChecks.length === 0,
    failedChecks
  };
}

async function withProbeTimeout(
  probe: () => boolean | Promise<boolean>
): Promise<boolean> {
  let timeout: NodeJS.Timeout | null = null;
  try {
    return await Promise.race([
      Promise.resolve().then(probe).catch(() => false),
      new Promise<boolean>((resolve) => {
        timeout = setTimeout(
          () => resolve(false),
          READINESS_PROBE_TIMEOUT_MS
        );
        timeout.unref();
      })
    ]);
  } finally {
    if (timeout) {
      clearTimeout(timeout);
    }
  }
}

async function main() {
  await securityEventService.connect();
  await sessionService.connect();
  await loaderStatusService.connect();
  await artifactTicketService?.connect();
  await artifactFileService?.connect();
  await deviceBindingService?.connect();
  await hardwareInventoryService?.connect();
  await maintenanceRestartService?.connect();
  const server = await new Promise<ReturnType<typeof app.listen>>(
    (resolve, reject) => {
      const candidate = app.listen(env.PORT);
      const onError = (error: Error) => {
        candidate.off("listening", onListening);
        reject(error);
      };
      const onListening = () => {
        candidate.off("error", onError);
        resolve(candidate);
      };
      candidate.once("error", onError);
      candidate.once("listening", onListening);
    }
  );
  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 64;
  server.maxRequestsPerSocket = 1_000;
  let shuttingDown = false;
  securityEventService.recordOperational({
    type: "service_lifecycle",
    severity: "info",
    code: "gateway_started",
    message: "The RageAuth secure loader gateway started.",
  });
  console.log(`RageAuth secure loader gateway listening on port ${env.PORT}`);

  async function shutdown(signal: string) {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    securityEventService.recordOperational({
      type: "service_lifecycle",
      severity: "info",
      code: "gateway_stopping",
      message: "The RageAuth secure loader gateway is stopping.",
      metadata: { signal },
    });
    console.log(`Received ${signal}; shutting down secure loader gateway`);
    const forceClose = setTimeout(() => {
      server.closeAllConnections();
    }, 10_000);
    forceClose.unref();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
    clearTimeout(forceClose);
    securityEventService.recordOperational({
      type: "service_lifecycle",
      severity: "info",
      code: "gateway_stopped",
      message: "The RageAuth secure loader gateway stopped.",
    });
    await disconnectServices();
    process.exit(0);
  }

  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGQUIT", () => void shutdown("SIGQUIT"));
  server.on("error", (error) => {
    securityEventService.recordOperational({
      type: "application_error",
      severity: "critical",
      code: "gateway_http_server_error",
      message: "The secure loader gateway HTTP server reported an error.",
      metadata: { error_type: error.name }
    });
    void shutdown("httpServerError");
  });
  process.on("uncaughtException", (error) => {
    securityEventService.recordOperational({
      type: "application_error",
      severity: "critical",
      code: "gateway_uncaught_exception",
      message: "The secure loader gateway encountered an uncaught exception.",
      metadata: { error_type: error.name }
    });
    void shutdown("uncaughtException");
  });
  process.on("unhandledRejection", (reason) => {
    securityEventService.recordOperational({
      type: "application_error",
      severity: "critical",
      code: "gateway_unhandled_rejection",
      message: "The secure loader gateway encountered an unhandled rejection.",
      metadata: {
        error_type: reason instanceof Error ? reason.name : "unknown"
      }
    });
    void shutdown("unhandledRejection");
  });
}

main().catch(async (error) => {
  securityEventService.recordOperational({
    type: "application_error",
    severity: "critical",
    code: "gateway_startup_failed",
    message: "The RageAuth secure loader gateway failed to start.",
    metadata: {
      error_type: error instanceof Error ? error.name : "unknown",
    },
  });
  console.error("Failed to start secure loader gateway", error instanceof Error ? error.message : error);
  await disconnectServices();
  process.exit(1);
});

async function disconnectServices(): Promise<void> {
  v2ProtocolService?.close();
  deviceAttestationService?.close();
  await Promise.allSettled([
    rageAuthService.close(),
    sessionService.disconnect(),
    loaderStatusService.disconnect(),
    artifactTicketService?.disconnect(),
    artifactFileService?.disconnect(),
    deviceBindingService?.disconnect(),
    hardwareInventoryService?.disconnect(),
    maintenanceRestartService?.disconnect()
  ]);
  await securityEventService.disconnect().catch(() => undefined);
}
