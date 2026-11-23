import assert from "node:assert/strict";
import { mock, test } from "node:test";

Object.assign(process.env, {
  NODE_ENV: "test",
  RAGEAUTH_BASE_URL: "https://auth.example.invalid/api/integration",
  RAGEAUTH_API_KEY: "test-api-key",
  RAGEAUTH_API_SECRET: "test-api-secret",
  BACKEND_SESSION_SECRET: "b".repeat(64),
  SESSION_ENCRYPTION_KEY: Buffer.alloc(32, 11).toString("base64"),
  SESSION_TTL_SECONDS: "8",
  V2_DEVICE_ATTESTATION_MODE: "off"
});

const { SessionService } = await import("../dist/services/session.service.js");
const applicationId = "9f043da8-ad1e-4418-bff9-2e088d03e0a9";
const input = {
  rageAuthUserId: "fixture-user",
  hardwareId: "fixture-hardware",
  gpuHardwareId: "fixture-gpu",
  rageAuthSessionToken: "fixture-core-session",
  loaderVersion: "2.0.0",
  ipAddress: "192.0.2.1",
  protocolVersion: 2,
  applicationId,
  deviceSnapshotDigest: `dev2_${"c".repeat(64)}`,
  deviceKeyId: "d".repeat(64)
};

test("revocation discards a late presence update from another in-flight request", async () => {
  const service = new SessionService();
  const { rawToken, session } = await service.createSession(input);
  assert.equal(await service.recordSuccessfulPresenceCheck(session, 5), true);
  assert.equal(await service.hasRecentPresenceCheck(session), true);
  assert.equal(await service.isSessionSnapshotCurrent(session), true);

  await service.revoke(rawToken);
  assert.equal(await service.recordSuccessfulPresenceCheck(session, 5), false);
  assert.equal(await service.isSessionSnapshotCurrent(session), false);
  assert.equal(await service.hasRecentPresenceCheck(session), false);
  assert.deepEqual(await service.listAdminSessions({ applicationId }), []);
});

test("presence and protected responses do not outlive the gateway session", async (t) => {
  mock.timers.enable({ apis: ["Date"], now: new Date("2026-11-21T12:00:00.000Z") });
  t.after(() => mock.timers.reset());
  const service = new SessionService();
  const { session } = await service.createSession(input);
  assert.equal(await service.recordSuccessfulPresenceCheck(session, 60), true);
  mock.timers.tick(7_999);
  assert.equal(await service.hasRecentPresenceCheck(session), true);
  mock.timers.tick(1);
  assert.equal(await service.hasRecentPresenceCheck(session), false);
  assert.equal(await service.isSessionSnapshotCurrent(session), false);
  assert.equal(await service.recordSuccessfulPresenceCheck(session, 60), false);
});

test("core-token rebind clears current presence without losing historical last-seen", async () => {
  const service = new SessionService();
  const { rawToken, session } = await service.createSession(input);
  assert.equal(await service.recordSuccessfulPresenceCheck(session, 5), true);
  const [before] = await service.listAdminSessions({ applicationId });
  assert.equal(before.online, true);
  assert.equal(await service.rebindCoreSessionToken(session, "new-fixture-core-session"), true);
  assert.equal(await service.isSessionSnapshotCurrent(session), false);
  assert.equal(await service.recordSuccessfulPresenceCheck(session, 5), false);

  const { session: replacement } = await service.validateSessionTokenDetailed(rawToken);
  assert.ok(replacement);
  const [rebound] = await service.listAdminSessions({ applicationId });
  assert.equal(rebound.online, false);
  assert.equal(rebound.last_seen_at, before.last_seen_at);
  assert.equal(await service.recordSuccessfulPresenceCheck(replacement, 5), true);
  assert.equal(await service.hasRecentPresenceCheck(replacement), true);
});
