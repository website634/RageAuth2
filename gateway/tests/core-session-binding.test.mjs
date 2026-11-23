import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { once } from "node:events";
import { test } from "node:test";

const userId = "fixture-user";
const applicationId = "9f043da8-ad1e-4418-bff9-2e088d03e0a9";
const binding = { applicationId, userId };
const serverTime = "2026-11-21T12:00:00.000Z";
const user = {
  id: userId,
  username: "fixture",
  membership: { is_active: true, is_lifetime: true, active_until: null }
};

test("V2 core responses are bound to the session account and application", async (t) => {
  const loginToken = "isolated-fixture-session";
  const rotatedToken = "rotated-fixture-session";
  let offlineCalls = 0;
  const server = http.createServer((req, res) => {
    let body;
    switch (req.url) {
      case "/api/integration/auth/login":
        body = { session_token: loginToken };
        break;
      case "/api/integration/auth/session/rotate":
        body = { session_token: rotatedToken };
        break;
      case "/api/integration/auth/session":
        body = { valid: true, user: { id: user.id }, server_time: serverTime };
        break;
      case "/api/integration/auth/presence/offline":
        offlineCalls += 1;
        body = { success: true };
        break;
      case "/api/integration/app_context":
        body = {
          application: { id: applicationId, name: "Test", variables: [], files: [] },
          user, server_time: serverTime
        };
        break;
      default:
        res.writeHead(404).end();
        return;
    }
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify(body));
  });
  t.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  Object.assign(process.env, {
    NODE_ENV: "test",
    RAGEAUTH_BASE_URL: `http://127.0.0.1:${server.address().port}/api/integration`,
    RAGEAUTH_API_KEY: "fixture-api-key",
    RAGEAUTH_API_SECRET: "fixture-api-secret",
    BACKEND_SESSION_SECRET: "b".repeat(64),
    SESSION_TTL_SECONDS: "8",
    SESSION_ENCRYPTION_KEY: crypto.randomBytes(32).toString("base64")
  });
  const { RageAuthService } = await import("../dist/services/rageauth.service.js");
  const service = new RageAuthService();
  const login = {
    license: "fixture-license",
    hardwareId: "fixture-hardware",
    expectedApplicationId: applicationId
  };
  assert.equal((await service.loginWithLicense(login)).userId, userId);
  assert.equal((await service.getMembershipInfo(loginToken, binding)).isActive, true);
  assert.deepEqual((await service.getClientContext(loginToken, binding)).application.files, []);
  assert.equal((await service.heartbeat(loginToken, userId)).serverTime, serverTime);
  assert.equal(await service.rotateSession(loginToken, binding), rotatedToken);

  const rejectsBinding = (error) => error?.statusCode === 403 &&
    error?.publicCode === "session_invalid";
  const otherUser = { ...binding, userId: "other-fixture-user" };
  const otherApp = { ...binding, applicationId: "53dade4b-57de-412c-9cb7-4538d90085c5" };
  await assert.rejects(service.loginWithLicense({
    ...login, expectedApplicationId: otherApp.applicationId
  }), rejectsBinding);
  await assert.rejects(service.getMembershipInfo(loginToken, otherUser), rejectsBinding);
  await assert.rejects(service.getClientContext(loginToken, otherApp), rejectsBinding);
  await assert.rejects(service.assertSessionAllowed(loginToken, otherUser), rejectsBinding);
  await assert.rejects(service.heartbeat(loginToken, otherUser.userId), rejectsBinding);
  await assert.rejects(service.rotateSession(loginToken, otherUser), rejectsBinding);
  assert.equal(offlineCalls, 0);

  const { SessionService } = await import("../dist/services/session.service.js");
  const sessions = new SessionService();
  const prepared = sessions.prepareSession({
    applicationId, rageAuthUserId: userId, hardwareId: "fixture-hardware",
    gpuHardwareId: "fixture-gpu-hardware", rageAuthSessionToken: rotatedToken,
    loaderVersion: "2.0.0", protocolVersion: 2, ipAddress: "192.0.2.1",
    deviceSnapshotDigest: "c".repeat(64), deviceKeyId: "d".repeat(64)
  });
  assert.equal(prepared.expiresIn, 8);
  const lease = await sessions.beginRotation(prepared.session);
  assert.ok(lease, "rotation lease must work for a gateway session shorter than 30 seconds");
  assert.equal(await sessions.releaseRotation(prepared.session, lease), true);
});
