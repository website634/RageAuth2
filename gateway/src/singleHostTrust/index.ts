import { loadTrustServiceConfig } from "./config.js";
import { SingleHostTrustService } from "./server.js";

const config = loadTrustServiceConfig();
const service = new SingleHostTrustService(config);
let shuttingDown = false;

async function shutdown(signal: string): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`Received ${signal}; stopping ${config.role} trust service`);
  await service.close();
}

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGQUIT", () => void shutdown("SIGQUIT"));
process.on("uncaughtException", (error) => {
  console.error("Trust service encountered an uncaught exception", error.name);
  void shutdown("uncaughtException").finally(() => process.exit(1));
});
process.on("unhandledRejection", (reason) => {
  console.error(
    "Trust service encountered an unhandled rejection",
    reason instanceof Error ? reason.name : "unknown"
  );
  void shutdown("unhandledRejection").finally(() => process.exit(1));
});

service
  .start()
  .then(() => {
    console.log(
      `RageAuth single-host ${config.role} trust service listening on port ${config.port}`
    );
  })
  .catch(async (error: unknown) => {
    console.error(
      "Trust service failed to start",
      error instanceof Error ? error.message : "unknown"
    );
    await service.close().catch(() => undefined);
    process.exit(1);
  });
