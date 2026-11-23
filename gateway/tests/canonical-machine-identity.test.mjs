import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import path from "node:path";
import { after, before, beforeEach, test } from "node:test";

const APP_ID = "11111111-2222-4333-8444-555555555555";
const SDK_HWID = "hw2_" + "1".repeat(64);
const CANONICAL_HWID = "hw2_" + "2".repeat(64);
const GPU_ID = "gpu2_" + "3".repeat(64);
const DEVICE_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

let coreServer;
let RageAuthService;
let boundHardwareId;
let failUpgradeBeforeCommit;
let loseUpgradeResponse;
let loginBodies;
let upgradeBodies;
let offlineTokens;

before(async () => {
  coreServer = http.createServer(async (request, response) => {
    const body = await readJson(request);
    if (request.url === "/api/integration/auth/login") {
      loginBodies.push(body);
      if (body?.credentials?.code !== "canonical-license") {
        sendJson(response, 401, { code: "license_not_found" });
        return;
      }
      if (boundHardwareId === null) {
        boundHardwareId = body.hardware_id;
      }
      if (body.hardware_id !== boundHardwareId) {
        sendJson(response, 401, { code: "hwid_mismatch" });
        return;
      }
      if (body.gpu_hardware_id !== GPU_ID) {
        sendJson(response, 401, { code: "gpu_hwid_mismatch" });
        return;
      }
      sendJson(response, 200, {
        session_token:
          body.hardware_id === CANONICAL_HWID
            ? "canonical-core-session"
            : "sdk-core-session"
      });
      return;
    }
    if (request.url === "/api/integration/app_context") {
      sendJson(response, 200, {
        user: {
          id: "canonical-user",
          membership: { is_active: true, is_lifetime: true, active_until: null }
        }
      });
      return;
    }
    if (request.url === "/api/integration/auth/upgrade_v2_device_identity") {
      upgradeBodies.push(body);
      assert.equal(bearerToken(request), "sdk-core-session");
      assert.equal(body.previous_hardware_id, SDK_HWID);
      assert.equal(body.hardware_id, CANONICAL_HWID);
      assert.equal(body.gpu_hardware_id, GPU_ID);
      if (failUpgradeBeforeCommit) {
        sendJson(response, 503, { code: "dependency_unavailable" });
        return;
      }
      boundHardwareId = CANONICAL_HWID;
      if (loseUpgradeResponse) {
        request.socket.destroy();
        return;
      }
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
    V2_LEGACY_IDENTITY_UPGRADE_ENABLED: "false",
    LEGACY_PROTOCOL_ENABLED: "false",
    V2_APPLICATION_ID: APP_ID,
    V2_SIGNING_PROVIDER: "local",
    V2_SIGNING_KEY_ID: "canonical-test-key",
    V2_SIGNING_PRIVATE_KEY_B64: signingKey,
    V2_ARTIFACT_ID: "canonical-test-artifact",
    V2_ARTIFACT_SHA256: "0".repeat(64),
    V2_ARTIFACT_PATH: path.resolve("tests", "fixtures", "localhost-cert.pem")
  });
  ({ RageAuthService } = await import("../dist/services/rageauth.service.js"));
});

beforeEach(() => {
  boundHardwareId = SDK_HWID;
  failUpgradeBeforeCommit = false;
  loseUpgradeResponse = false;
  loginBodies = [];
  upgradeBodies = [];
  offlineTokens = [];
});

after(async () => {
  await close(coreServer);
});

test("an existing V2 binding migrates after proving the previous identity", async () => {
  const service = new RageAuthService();
  const result = await login(service);

  assert.equal(result.sessionToken, "sdk-core-session");
  assert.deepEqual(
    loginBodies.map((body) => body.hardware_id),
    [CANONICAL_HWID, SDK_HWID]
  );
  assert.equal(upgradeBodies.length, 1);
  assert.equal(boundHardwareId, CANONICAL_HWID);

  loginBodies = [];
  const second = await login(service);
  assert.equal(second.sessionToken, "canonical-core-session");
  assert.deepEqual(
    loginBodies.map((body) => body.hardware_id),
    [CANONICAL_HWID]
  );
  assert.equal(upgradeBodies.length, 1);
  await service.close();
});

test("a new device binds directly to the CPU and SMBIOS identity", async () => {
  boundHardwareId = null;
  const service = new RageAuthService();
  const result = await login(service);

  assert.equal(result.sessionToken, "canonical-core-session");
  assert.equal(boundHardwareId, CANONICAL_HWID);
  assert.deepEqual(
    loginBodies.map((body) => body.hardware_id),
    [CANONICAL_HWID]
  );
  assert.equal(upgradeBodies.length, 0);
  await service.close();
});

test("a committed migration recovers when its response is lost", async () => {
  loseUpgradeResponse = true;
  const service = new RageAuthService();
  const result = await login(service);

  assert.equal(result.sessionToken, "canonical-core-session");
  assert.deepEqual(
    loginBodies.map((body) => body.hardware_id),
    [CANONICAL_HWID, SDK_HWID, CANONICAL_HWID]
  );
  assert.deepEqual(offlineTokens, ["sdk-core-session"]);
  await service.close();
});

test("a transient migration failure preserves the authenticated session", async () => {
  failUpgradeBeforeCommit = true;
  const service = new RageAuthService();
  const result = await login(service);

  assert.equal(result.sessionToken, "sdk-core-session");
  assert.equal(boundHardwareId, SDK_HWID);
  assert.deepEqual(
    loginBodies.map((body) => body.hardware_id),
    [CANONICAL_HWID, SDK_HWID, CANONICAL_HWID]
  );
  assert.equal(upgradeBodies.length, 1);
  assert.deepEqual(offlineTokens, []);
  await service.close();
});

function login(service) {
  return service.loginWithLicense({
    license: "canonical-license",
    hardwareId: SDK_HWID,
    canonicalHardwareId: CANONICAL_HWID,
    gpuHardwareId: GPU_ID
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
  return chunks.length === 0
    ? null
    : JSON.parse(Buffer.concat(chunks).toString("utf8"));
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
