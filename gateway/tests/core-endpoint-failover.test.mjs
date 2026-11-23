import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { after, before, test } from "node:test";

let primaryServer;
let backupServer;
let primaryHealthy = true;
let primaryLoginMode = "reset";
let primaryContextMode = "normal";
let backupLoginCalls = 0;
let backupContextCalls = 0;
let RageAuthService;

before(async () => {
  primaryServer = http.createServer(async (request, response) => {
    await readBody(request);
    if (request.url === "/health/ready") {
      sendJson(response, primaryHealthy ? 200 : 503, {
        status: primaryHealthy ? "ok" : "unavailable"
      });
      return;
    }
    if (request.url === "/api/integration/auth/login") {
      if (primaryLoginMode === "reset") {
        request.socket.destroy();
        return;
      }
      sendJson(response, 200, { session_token: "primary-session" });
      return;
    }
    if (
      request.url === "/api/integration/app_context" &&
      primaryContextMode === "slow_body"
    ) {
      sendSlowAuthenticatedContext(response, "primary", 1_500);
      return;
    }
    sendAuthenticatedContext(response, request.url, "primary");
  });
  backupServer = http.createServer(async (request, response) => {
    await readBody(request);
    if (request.url === "/health/ready") {
      sendJson(response, 200, { status: "ok" });
      return;
    }
    if (request.url === "/api/integration/auth/login") {
      backupLoginCalls += 1;
      sendJson(response, 200, { session_token: "backup-session" });
      return;
    }
    if (request.url === "/api/integration/app_context") {
      backupContextCalls += 1;
    }
    sendAuthenticatedContext(response, request.url, "backup");
  });
  await Promise.all([listen(primaryServer), listen(backupServer)]);

  const primaryPort = primaryServer.address().port;
  const backupPort = backupServer.address().port;
  Object.assign(process.env, {
    NODE_ENV: "test",
    RAGEAUTH_BASE_URL:
      `http://127.0.0.1:${primaryPort}/api/integration/`,
    RAGEAUTH_HEALTH_URL:
      `http://127.0.0.1:${primaryPort}/health/ready`,
    RAGEAUTH_BACKUP_BASE_URL:
      `http://127.0.0.1:${backupPort}/api/integration/`,
    RAGEAUTH_BACKUP_HEALTH_URL:
      `http://127.0.0.1:${backupPort}/health/ready`,
    RAGEAUTH_API_KEY: "test-api-key",
    RAGEAUTH_API_SECRET: "test-api-secret",
    RAGEAUTH_REQUEST_TIMEOUT_MS: "1000",
    BACKEND_SESSION_SECRET: "b".repeat(64),
    SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64")
  });
  ({ RageAuthService } = await import(
    "../dist/services/rageauth.service.js"
  ));
});

after(async () => {
  await Promise.all([close(primaryServer), close(backupServer)]);
});

test("core failover selects a healthy adapter without replaying ambiguous logins", async () => {
  const ambiguous = new RageAuthService();
  assert.equal(await ambiguous.healthCheck(), true);
  backupLoginCalls = 0;
  await assert.rejects(
    login(ambiguous),
    (error) => error?.publicCode === "network_error"
  );
  assert.equal(backupLoginCalls, 0);
  await ambiguous.close();

  primaryHealthy = false;
  const healthSelected = new RageAuthService();
  assert.equal(await healthSelected.healthCheck(), true);
  assert.deepEqual(await login(healthSelected), {
    sessionToken: "backup-session",
    userId: "backup-user",
    membership: {
      isActive: true,
      isLifetime: true,
      activeUntil: null,
      remainingSeconds: null
    }
  });
  assert.equal(backupLoginCalls, 1);
  await healthSelected.close();

  primaryHealthy = true;
  primaryContextMode = "slow_body";
  backupContextCalls = 0;
  const bodyTimeout = new RageAuthService();
  assert.equal(await bodyTimeout.healthCheck(), true);
  assert.deepEqual(
    await bodyTimeout.getMembershipInfo("existing-core-session"),
    {
      isActive: true,
      isLifetime: true,
      activeUntil: null,
      remainingSeconds: null
    }
  );
  assert.equal(backupContextCalls, 1);
  await bodyTimeout.close();
  primaryContextMode = "normal";

  primaryHealthy = true;
  primaryLoginMode = "success";
  const preconnectFailure = new RageAuthService();
  assert.equal(await preconnectFailure.healthCheck(), true);
  await close(primaryServer);
  assert.deepEqual(await login(preconnectFailure), {
    sessionToken: "backup-session",
    userId: "backup-user",
    membership: {
      isActive: true,
      isLifetime: true,
      activeUntil: null,
      remainingSeconds: null
    }
  });
  assert.equal(backupLoginCalls, 2);
  await preconnectFailure.close();
});

function login(service) {
  return service.loginWithLicense({
    license: "failover-license",
    hardwareId: "hw2_" + "1".repeat(64),
    gpuHardwareId: "gpu2_" + "2".repeat(64)
  });
}

function sendAuthenticatedContext(response, url, prefix) {
  if (url === "/api/integration/app_context") {
    sendJson(response, 200, {
      user: {
        id: `${prefix}-user`,
        membership: {
          is_active: true,
          is_lifetime: true,
          active_until: null
        }
      }
    });
    return;
  }
  if (url === "/api/integration/auth/presence/offline") {
    sendJson(response, 200, { success: true });
    return;
  }
  sendJson(response, 404, { code: "not_found" });
}

function sendSlowAuthenticatedContext(response, prefix, delayMs) {
  const body = Buffer.from(JSON.stringify({
    user: {
      id: `${prefix}-user`,
      membership: {
        is_active: true,
        is_lifetime: true,
        active_until: null
      }
    }
  }), "utf8");
  const splitAt = Math.max(1, Math.floor(body.length / 2));
  response.writeHead(200, {
    "content-type": "application/json",
    "content-length": body.length
  });
  response.write(body.subarray(0, splitAt));
  setTimeout(() => {
    if (!response.destroyed) {
      response.end(body.subarray(splitAt));
    }
  }, delayMs);
}

async function readBody(request) {
  for await (const _chunk of request) {
    // Drain the bounded test request.
  }
}

function sendJson(response, status, value) {
  const body = Buffer.from(JSON.stringify(value), "utf8");
  response.writeHead(status, {
    "content-type": "application/json",
    "content-length": body.length
  });
  response.end(body);
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
}

function close(server) {
  if (!server?.listening) {
    return Promise.resolve();
  }
  return new Promise((resolve) => server.close(resolve));
}
