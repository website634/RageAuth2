import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import { after, before, beforeEach, test } from "node:test";

const APP_ID = "11111111-2222-4333-8444-555555555555";
const V2_HWID = "hw2_" + "1".repeat(64);
const V2_GPU = "gpu2_" + "2".repeat(64);
const LEGACY_HWID = "hw_" + "3".repeat(64);
const LEGACY_GPU = "gpu_" + "4".repeat(64);
const DEVICE_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

let coreServer;
let RageAuthService;
let mode;
let upgraded;
let loginBodies;
let upgradeBodies;
let offlineTokens;

before(async () => {
  coreServer = http.createServer(async (request, response) => {
    const body = await readJson(request);
    if (request.url === "/api/integration/auth/login") {
      loginBodies.push(body);
      const hardwareId = body?.hardware_id;
      if (mode === "invalid_license") {
        sendJson(response, 401, { code: "license_not_found" });
        return;
      }
      if (mode === "inactive_membership") {
        sendJson(response, 200, { session_token: "inactive-core-session" });
        return;
      }
      if (hardwareId === V2_HWID && !upgraded) {
        sendJson(response, 401, { code: "hwid_mismatch" });
        return;
      }
      if (hardwareId === LEGACY_HWID) {
        sendJson(response, 200, { session_token: "legacy-core-session" });
        return;
      }
      if (hardwareId === V2_HWID && upgraded) {
        sendJson(response, 200, { session_token: "v2-core-session" });
        return;
      }
      sendJson(response, 401, { code: "license_not_found" });
      return;
    }
    if (request.url === "/api/integration/app_context") {
      const token = bearerToken(request);
      sendJson(response, 200, {
        user: {
          id: token === "inactive-core-session" ? "inactive-user" : "legacy-user",
          membership: token === "inactive-core-session"
            ? { is_active: false }
            : { is_active: true, is_lifetime: true, active_until: null }
        }
      });
      return;
    }
    if (
      request.url ===
      "/api/integration/auth/upgrade_legacy_device_identity"
    ) {
      upgradeBodies.push(body);
      assert.equal(bearerToken(request), "legacy-core-session");
      if (mode === "lost_upgrade_response") {
        upgraded = true;
        request.socket.destroy();
        return;
      }
      if (mode === "malformed_upgrade_response") {
        sendJson(response, 200, {
          success: true,
          migrated: true,
          device_id: "not-a-uuid"
        });
        return;
      }
      upgraded = true;
      sendJson(response, 200, {
        success: true,
        migrated: true,
        device_id: DEVICE_ID
      });
      return;
    }
    if (request.url === "/api/integration/auth/presence/offline") {
      offlineTokens.push(bearerToken(request));
      sendJson(response, 200, { success: true, disconnected_at: null });
      return;
    }
    sendJson(response, 404, { code: "not_found" });
  });
  await listen(coreServer);

  const signingKey = crypto.generateKeyPairSync("ed25519").privateKey.export({
    format: "der",
    type: "pkcs8"
  }).toString("base64");
  Object.assign(process.env, {
    NODE_ENV: "test",
    RAGEAUTH_BASE_URL:
      `http://127.0.0.1:${coreServer.address().port}/api/integration`,
    RAGEAUTH_API_KEY: "test-api-key",
    RAGEAUTH_API_SECRET: "test-api-secret",
    RAGEAUTH_APPLICATION_ID: APP_ID,
    BACKEND_SESSION_SECRET: "b".repeat(64),
    SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64"),
    V2_ENABLED: "true",
    V2_LEGACY_IDENTITY_UPGRADE_ENABLED: "true",
    LEGACY_PROTOCOL_ENABLED: "false",
    V2_APPLICATION_ID: APP_ID,
    V2_SIGNING_PROVIDER: "local",
    V2_SIGNING_KEY_ID: "migration-test-key",
    V2_SIGNING_PRIVATE_KEY_B64: signingKey,
    V2_ARTIFACT_ID: "migration-test-artifact",
    V2_ARTIFACT_SHA256: "0".repeat(64),
    V2_ARTIFACT_PATH: path.resolve("tests", "fixtures", "localhost-cert.pem")
  });
  ({ RageAuthService } = await import("../dist/services/rageauth.service.js"));
});

beforeEach(() => {
  mode = "success";
  upgraded = false;
  loginBodies = [];
  upgradeBodies = [];
  offlineTokens = [];
});

after(async () => {
  await close(coreServer);
});

test("an exact legacy session upgrades once after a V2 HWID mismatch", async () => {
  const service = new RageAuthService();
  const result = await login(service);
  assert.equal(result.sessionToken, "legacy-core-session");
  assert.deepEqual(
    loginBodies.map((body) => body.hardware_id),
    [V2_HWID, LEGACY_HWID]
  );
  assert.deepEqual(upgradeBodies, [{
    legacy_hardware_id: LEGACY_HWID,
    legacy_gpu_hardware_id: LEGACY_GPU,
    hardware_id: V2_HWID,
    gpu_hardware_id: V2_GPU
  }]);
  await service.close();
});

test("invalid and inactive licenses never enter legacy identity fallback", async () => {
  for (const failureMode of ["invalid_license", "inactive_membership"]) {
    mode = failureMode;
    const service = new RageAuthService();
    await assert.rejects(
      login(service),
      (error) => error?.publicCode === (
        failureMode === "invalid_license"
          ? "license_not_found"
          : "auth_failed"
      )
    );
    assert.equal(loginBodies.length, 1);
    assert.equal(upgradeBodies.length, 0);
    await service.close();
    loginBodies = [];
    offlineTokens = [];
  }
});

test("a lost upgrade response recovers through a fresh V2 core login", async () => {
  mode = "lost_upgrade_response";
  const service = new RageAuthService();
  const result = await login(service);
  assert.equal(result.sessionToken, "v2-core-session");
  assert.deepEqual(
    loginBodies.map((body) => body.hardware_id),
    [V2_HWID, LEGACY_HWID, V2_HWID]
  );
  assert.deepEqual(offlineTokens, ["legacy-core-session"]);
  await service.close();
});

test("malformed upgrade responses fail closed after bounded recovery", async () => {
  mode = "malformed_upgrade_response";
  const service = new RageAuthService();
  await assert.rejects(
    login(service),
    (error) => error?.publicCode === "upstream_invalid_response"
  );
  assert.equal(upgradeBodies.length, 1);
  assert.deepEqual(offlineTokens, ["legacy-core-session"]);
  await service.close();
});

function login(service) {
  return service.loginWithLicense({
    license: "migration-license",
    hardwareId: V2_HWID,
    gpuHardwareId: V2_GPU,
    legacyHardwareId: LEGACY_HWID,
    legacyGpuHardwareId: LEGACY_GPU
  });
}

function bearerToken(request) {
  return String(request.headers.authorization ?? "").replace(/^Bearer /, "");
}

async function readJson(request) {
  const chunks = [];
  for await (const chunk of request) {
    chunks.push(Buffer.from(chunk));
  }
  if (chunks.length === 0) {
    return null;
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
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
  return new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
}
