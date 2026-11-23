import { CoreAdapter } from "./coreAdapter.js";
import { loadCoreAdapterConfig } from "./config.js";
import { RedisCoreNonceStore } from "./nonceStore.js";

process.umask(0o077);

const config = loadCoreAdapterConfig();
const nonceStore = new RedisCoreNonceStore({
  url: config.redisUrl,
  certificateAuthority: config.redisCertificateAuthority,
  prefix: config.redisPrefix
});
const adapter = new CoreAdapter(config, nonceStore);
let shuttingDown = false;

async function shutdown(signal: string, exitCode: number): Promise<void> {
  if (shuttingDown) {
    return;
  }
  shuttingDown = true;
  console.log(JSON.stringify({
    timestamp: new Date().toISOString(),
    service: "rageauth-v2-core-adapter",
    event: "shutdown_requested",
    signal
  }));
  await adapter.close().catch(() => undefined);
  process.exitCode = exitCode;
}

process.once("SIGTERM", () => {
  void shutdown("SIGTERM", 0);
});
process.once("SIGINT", () => {
  void shutdown("SIGINT", 0);
});
process.once("uncaughtException", () => {
  void shutdown("uncaught_exception", 1);
});
process.once("unhandledRejection", () => {
  void shutdown("unhandled_rejection", 1);
});

try {
  await adapter.start();
} catch {
  console.error(JSON.stringify({
    timestamp: new Date().toISOString(),
    service: "rageauth-v2-core-adapter",
    event: "startup_failed"
  }));
  await adapter.close().catch(() => undefined);
  process.exitCode = 1;
}
